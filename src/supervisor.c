/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "internal.h"
#include "json.h"
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_HANDLERS 32		/* requests being served by helper processes */
#define MAX_FOLLOWERS 8		/* of which log followers */
#define MAX_CLIENTS 64		/* control clients waiting for a complete request */
#define MAX_REQUEST 65536	/* largest accepted request body */
#define MAX_CLIENT_FDS 4
#define CLIENT_TIMEOUT_MS 30000	/* a client must finish its request within this, however slowly it drips */
#define CLIENT_IDLE_MS 10000	/* a partial or idle request is dropped after this long without a byte */
#define LOG_DEFAULT_MAX (10ull << 20)
#define DEFAULT_STOP_GRACE_MS 10000
#define STATE_GONE_GRACE_MS 2000
#define POLL_IDLE_MS 500
#define POLL_BUSY_MS 100
#define RESTART_BACKOFF_BASE_MS 100
#define RESTART_BACKOFF_MAX_SHIFT 6
#define RESTART_BACKOFF_CAP_MS 5000
#define START_FAILED_RETRY_MS 1000
#define EXIT_TIMED_OUT 124
#define EXIT_START_FAILED 125
#define SOCKET_PATH_MAX 107	/* sizeof sun_path - 1 */
#define POLL_FIXED_SLOTS 5	/* listener, cell, two tee pipes, log pipe */
#define MAX_SUBS 16		/* event subscribers */
#define SUB_QUEUE_MAX 16384	/* bytes queued per subscriber before frames are dropped */
#define LOG_EVENT_CHUNK 2048	/* largest log payload in one event */
#define OOM_CHECK_MS 200
#define CTL_BROKER 6		/* handler kind: one sub-broker request */
#define MAX_BROKER_HANDLERS 16
#define DELEG_POLL_MS 200
#define PARENT_CHECK_MS 250
#define DISK_CHECK_MS 10000
#define DISK_MAX_ENTRIES 1000000
#define SUB_FLUSH_MS 200	/* final flush when the supervisor ends */

struct ctl_client {
	int fd, nfds, hello, broker;
	uint64_t born_ms, last_ms;
	size_t have, need;
	unsigned char *buf;
	int fds[MAX_CLIENT_FDS];
};

struct subscriber {
	int fd;
	bool want_log, children_only;
	uint64_t dropped;	/* frames dropped since the last one that was queued */
	size_t qlen;
	unsigned char *q;
};

struct supervisor {
	juno_spec *spec;
	const char *name;
	char runtime_dir[512], data_dir[512];
	int runtime_fd, data_fd;	/* the verified state directories */
	int listen_fd, lock_fd;
	juno_cell *cell;
	int restarts, last_exit;
	bool stopping, state_gone;
	uint64_t kill_at_ms, restart_at_ms;
	time_t started;
	ino_t runtime_ino;
	pid_t handlers[MAX_HANDLERS];
	char handler_kind[MAX_HANDLERS];
	int handler_count;
	int log_pipe[2];		/* detached: payload and supervisor output */
	int tee_out[2], tee_err[2];	/* foreground: payload output goes to the terminal and the log */
	int log_fd;
	uint64_t log_size, log_max;
	struct ctl_client clients[MAX_CLIENTS];
	int client_count;
	struct subscriber subs[MAX_SUBS];
	int nsubs, nwant_log;
	uint64_t oom_count, oom_check_ms;
	int blisten_fd;			/* delegate: the sub-broker socket */
	struct juno_deleg_watch watch;
	uint64_t deleg_ms, parent_ms;
	int freeze_fd;			/* the client that froze the cell; its connection closing thaws it */
	uint64_t freeze_until_ms;
	uint64_t disk_check_ms;
	bool disk_over;			/* soft cap passed: new execs are refused */
};

static volatile sig_atomic_t stop_requested;
static void on_term(int sig) { (void)sig; stop_requested = 1; }

static const char *state_name(const struct supervisor *sup)
{
	if (sup->stopping)
		return "stopping";
	return sup->cell ? "running" : "restarting";
}

/* --- event subscribers: a bounded byte queue each, never blocking the supervisor --- */

static void sub_close(struct supervisor *sup, int index)
{
	struct subscriber *sub = &sup->subs[index];

	sup->nwant_log -= sub->want_log;
	close(sub->fd);
	free(sub->q);
	*sub = sup->subs[--sup->nsubs];
}

/* Push queued bytes without waiting; returns -1 when the peer is gone. */
static int sub_flush(struct subscriber *sub)
{
	while (sub->qlen) {
		ssize_t n = send(sub->fd, sub->q, sub->qlen, MSG_NOSIGNAL | MSG_DONTWAIT);

		if (n > 0) {
			memmove(sub->q, sub->q + n, sub->qlen - n);
			sub->qlen -= n;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else {
			return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
		}
	}
	return 0;
}

static uint64_t realtime_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* {"event":NAME,"ts":MS,<fields>[,"dropped":N]} to every subscriber that has room. */
static void emit_event(struct supervisor *sup, const char *name, const char *fields, bool is_log)
{
	uint64_t ts = realtime_ms();

	for (int i = sup->nsubs - 1; i >= 0; i--) {
		struct subscriber *sub = &sup->subs[i];
		struct jbuf b = { 0 };
		uint32_t length;

		if ((is_log && !sub->want_log) || (sub->children_only && strncmp(name, "child_", 6)))
			continue;
		if (sub_flush(sub) < 0) {
			sub_close(sup, i);
			continue;
		}
		jb_raw(&b, "{\"event\":");
		jb_str(&b, name, strlen(name));
		jb_raw(&b, ",\"ts\":");
		jb_int(&b, ts);
		if (fields && *fields) {
			jb_raw(&b, ",");
			jb_raw(&b, fields);
		}
		if (sub->dropped) {
			jb_raw(&b, ",\"dropped\":");
			jb_int(&b, sub->dropped);
		}
		jb_raw(&b, "}");
		length = b.len;
		if (b.err || sub->qlen + 4 + b.len > SUB_QUEUE_MAX) {
			sub->dropped++;
		} else {
			memcpy(sub->q + sub->qlen, &length, 4);
			memcpy(sub->q + sub->qlen + 4, b.p, b.len);
			sub->qlen += 4 + b.len;
			sub->dropped = 0;
			if (sub_flush(sub) < 0)
				sub_close(sup, i);
		}
		jb_free(&b);
	}
}

/* Length of the valid UTF-8 sequence at s (0 when invalid). */
static size_t utf8_seq(const unsigned char *s, size_t n)
{
	unsigned char c = s[0];
	size_t len = c < 0x80 ? 1 : c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 :
		     c >= 0xf0 && c <= 0xf4 ? 4 : 0;

	if (!len || len > n)
		return 0;
	for (size_t i = 1; i < len; i++) {
		if ((s[i] & 0xc0) != 0x80)
			return 0;
	}
	if ((c == 0xe0 && s[1] < 0xa0) || (c == 0xed && s[1] > 0x9f) ||
	    (c == 0xf0 && s[1] < 0x90) || (c == 0xf4 && s[1] > 0x8f))
		return 0;
	return len;
}

/* Log bytes as "log" events; invalid UTF-8 and NUL become '?'. */
static void emit_log_event(struct supervisor *sup, const char *data, size_t len)
{
	while (len && sup->nwant_log) {
		size_t take = len < LOG_EVENT_CHUNK ? len : LOG_EVENT_CHUNK, i = 0, o = 0;
		char text[LOG_EVENT_CHUNK];
		struct jbuf b = { 0 };

		while (i < take) {
			size_t n = data[i] ? utf8_seq((const unsigned char *)data + i, take - i) : 0;

			if (!n) {
				text[o++] = '?';
				i++;
			} else {
				memcpy(text + o, data + i, n);
				o += n;
				i += n;
			}
		}
		jb_raw(&b, "\"data\":");
		jb_str(&b, text, o);
		if (!b.err)
			emit_event(sup, "log", b.p, true);
		jb_free(&b);
		data += take;
		len -= take;
	}
}

/* oom_kill from the cell's cgroup memory.events; emits "oom" when it grows. */
static void check_oom(struct supervisor *sup, bool force)
{
	char path[600], text[512], fields[48];
	uint64_t now = juno_now_ms(), count;
	const char *line;
	FILE *fp;
	size_t n;

	if (!sup->cell || !sup->cell->cgroup || (!force && now - sup->oom_check_ms < OOM_CHECK_MS))
		return;
	sup->oom_check_ms = now;
	snprintf(path, sizeof path, "%s/memory.events", sup->cell->cgroup);
	if (!(fp = fopen(path, "re")))
		return;
	n = fread(text, 1, sizeof text - 1, fp);
	fclose(fp);
	text[n] = 0;
	line = strstr(text, "oom_kill ");
	if (!line || (line != text && line[-1] != '\n'))
		return;
	count = strtoull(line + 9, NULL, 10);
	if (count > sup->oom_count) {
		sup->oom_count = count;
		snprintf(fields, sizeof fields, "\"count\":%llu", (unsigned long long)count);
		emit_event(sup, "oom", fields, false);
	}
}

static void log_write(struct supervisor *sup, const char *data, size_t len);

static void emit_started(struct supervisor *sup)
{
	char fields[64];

	sup->oom_count = 0;
	sup->oom_check_ms = 0;
	snprintf(fields, sizeof fields, "\"pid\":%d", sup->cell ? juno_cell_pid(sup->cell) : 0);
	emit_event(sup, "started", fields, false);
	for (int i = 0; sup->spec && i < sup->spec->nmounts; i++) {
		const struct juno_mount *m = &sup->spec->mounts[i];
		char line[512];
		int n;

		if (!(m->flags & JUNO_MNT_DEVICE))
			continue;
		n = snprintf(line, sizeof line, "juno: device %s granted\n", m->src);
		log_write(sup, line, n < (int)sizeof line ? n : (int)sizeof line - 1);
		struct jbuf jb = { 0 };

		jb_raw(&jb, "\"path\":");
		jb_str(&jb, m->src, strlen(m->src));
		if (!jb.err && jb.p)
			emit_event(sup, "device", jb.p, false);
		jb_free(&jb);
	}
}

static int format_status(const struct supervisor *sup, char *buf, size_t len)
{
	return snprintf(buf, len, "state=%s\npid=%d\nsupervisor=%d\nstarted=%ld\nrestarts=%d\nexit=%d\n",
		state_name(sup), sup->cell ? juno_cell_pid(sup->cell) : 0, getpid(), (long)sup->started,
		sup->restarts, sup->last_exit);
}

static void write_status(const struct supervisor *sup)
{
	char text[512];
	int len = format_status(sup, text, sizeof text);

	juno_put_file_at(sup->runtime_fd, "status", text, len);
}

/* Reply frame: u32 length (status + payload), i32 status, payload. */
static int reply(int fd, int status, const void *payload, size_t payload_len)
{
	uint32_t length = 4 + payload_len;
	int32_t status_code = status;
	char *frame = malloc(8 + payload_len);
	ssize_t sent;

	if (!frame)
		return -1;
	memcpy(frame, &length, 4);
	memcpy(frame + 4, &status_code, 4);
	if (payload_len)
		memcpy(frame + 8, payload, payload_len);
	sent = send(fd, frame, 8 + payload_len, MSG_NOSIGNAL);
	free(frame);
	return sent < 0 ? -1 : 0;
}

static int reply_with_fd(int fd, int passed_fd)
{
	int32_t header[2] = { 4, 0 };
	char control[CMSG_SPACE(sizeof(int))] = { 0 };
	struct iovec iov = { header, sizeof header };
	struct msghdr msg = {
		.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control,
	};
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);

	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &passed_fd, sizeof passed_fd);
	return sendmsg(fd, &msg, MSG_NOSIGNAL) < 0 ? -1 : 0;
}

/* --- freeze for snapshots: cgroup.freeze, held while the requesting connection stays open --- */

static int cg_put(const char *cgroup, const char *file, const char *value)
{
	char path[600];
	int fd, rc = 0;

	snprintf(path, sizeof path, "%s/%s", cgroup, file);
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (write(fd, value, strlen(value)) < 0)
		rc = -errno;
	close(fd);
	return rc;
}

static int cg_frozen(const char *cgroup)
{
	char path[600], text[512];
	FILE *fp;
	size_t n;

	snprintf(path, sizeof path, "%s/cgroup.events", cgroup);
	if (!(fp = fopen(path, "re")))
		return 0;
	n = fread(text, 1, sizeof text - 1, fp);
	fclose(fp);
	text[n] = 0;
	return strstr(text, "frozen 1") != NULL;
}

static void thaw_cell(struct supervisor *sup)
{
	if (sup->freeze_fd < 0)
		return;
	if (sup->cell && sup->cell->cgroup)
		cg_put(sup->cell->cgroup, "cgroup.freeze", "0");
	close(sup->freeze_fd);
	sup->freeze_fd = -1;
}

static void begin_stop(struct supervisor *sup, uint32_t grace_ms)
{
	if (sup->stopping)
		return;
	thaw_cell(sup);
	sup->stopping = true;
	sup->kill_at_ms = juno_now_ms() + grace_ms;
	if (sup->cell)
		juno_cell_kill(sup->cell, SIGTERM);
	write_status(sup);
}

/* --- log: size-capped, one rotation; the payload only ever holds a pipe --- */

static void log_open(struct supervisor *sup)
{
	struct stat st;

	sup->log_fd = openat(sup->data_fd, "log", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
	sup->log_size = sup->log_fd >= 0 && fstat(sup->log_fd, &st) == 0 ? (uint64_t)st.st_size : 0;
}

static void log_write(struct supervisor *sup, const char *data, size_t len)
{
	ssize_t written;

	if (sup->nwant_log)
		emit_log_event(sup, data, len);
	if (sup->log_fd < 0)
		return;
	if (sup->log_size + len > sup->log_max) {
		close(sup->log_fd);
		renameat(sup->data_fd, "log", sup->data_fd, "log.1");
		log_open(sup);
		if (sup->log_fd < 0)
			return;
	}
	written = write(sup->log_fd, data, len);
	if (written > 0)
		sup->log_size += written;
}

/* fd -> the log (and, in the foreground, also to out) */
static void pump_output(struct supervisor *sup, int read_fd, int out_fd)
{
	char buf[8192];
	ssize_t got;

	while ((got = read(read_fd, buf, sizeof buf)) > 0) {
		if (out_fd >= 0) {
			ssize_t written = write(out_fd, buf, got);

			(void)written;
		}
		log_write(sup, buf, got);
	}
}

/* --- v1 frames: u32 length, JSON object --- */

struct rctx {
	int v1;
	long long id;
};

static int send_frame(int fd, const struct jbuf *b, int passed_fd)
{
	uint32_t length = b->len;
	char *frame = malloc(4 + b->len);
	char control[CMSG_SPACE(sizeof(int))] = { 0 };
	struct iovec iov;
	struct msghdr msg = { .msg_iovlen = 1 };
	ssize_t sent;

	if (!frame)
		return -1;
	memcpy(frame, &length, 4);
	memcpy(frame + 4, b->p, b->len);
	iov = (struct iovec){ frame, 4 + b->len };
	msg.msg_iov = &iov;
	if (passed_fd >= 0) {
		struct cmsghdr *cmsg;

		msg.msg_control = control;
		msg.msg_controllen = sizeof control;
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &passed_fd, sizeof passed_fd);
	}
	sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
	if (sent > 0 && (size_t)sent < 4 + b->len)
		sent = send(fd, frame + sent, 4 + b->len - sent, MSG_NOSIGNAL) < 0 ? -1 : 0;
	free(frame);
	return sent < 0 ? -1 : 0;
}

static void jb_head(struct jbuf *b, const struct rctx *c, int ok)
{
	jb_raw(b, "{");
	if (c && c->id >= 0) {
		jb_raw(b, "\"id\":");
		jb_int(b, c->id);
		jb_raw(b, ",");
	}
	jb_raw(b, ok ? "\"ok\":true" : "\"ok\":false");
}

/* Error reply; code NULL maps the errno. */
static void v1_error(int fd, const struct rctx *c, const char *code, int err, const char *msg)
{
	struct jbuf b = { 0 };

	jb_head(&b, c, 0);
	jb_raw(&b, ",\"err\":{\"code\":");
	jb_str(&b, code ? code : juno_err_code(err), strlen(code ? code : juno_err_code(err)));
	jb_raw(&b, ",\"msg\":");
	jb_str(&b, msg ? msg : "", msg ? strlen(msg) : 0);
	jb_raw(&b, "}}");
	if (!b.err)
		send_frame(fd, &b, -1);
	jb_free(&b);
}

/* Answer with a failure in whichever dialect the request came in. */
static void rep_error(int fd, const struct rctx *c, int err, const char *msg)
{
	if (c->v1)
		v1_error(fd, c, NULL, err, msg);
	else
		reply(fd, -err, msg, msg ? strlen(msg) : 0);
}


/* --- disk usage of the cell's uppers: bounded walk, each inode counted once --- */

struct du_key { dev_t dev; ino_t ino; };

struct du {
	uint64_t bytes, entries;
	bool partial;
	struct du_key *seen;	/* open-addressed set of multiply linked inodes */
	size_t cap, used;
};

static bool du_seen(struct du *d, dev_t dev, ino_t ino)
{
	size_t h;

	if (d->used * 2 >= d->cap) {
		size_t ncap = d->cap ? d->cap * 2 : 1024;
		struct du_key *n = calloc(ncap, sizeof *n);

		if (!n) {
			d->partial = true;
			return false;
		}
		for (size_t i = 0; i < d->cap; i++) {
			if (!d->seen[i].ino)
				continue;
			h = (d->seen[i].ino * 11400714819323198485ull) % ncap;
			while (n[h].ino)
				h = (h + 1) % ncap;
			n[h] = d->seen[i];
		}
		free(d->seen);
		d->seen = n;
		d->cap = ncap;
	}
	h = (ino * 11400714819323198485ull) % d->cap;
	while (d->seen[h].ino) {
		if (d->seen[h].ino == ino && d->seen[h].dev == dev)
			return true;
		h = (h + 1) % d->cap;
	}
	d->seen[h].dev = dev;
	d->seen[h].ino = ino;
	d->used++;
	return false;
}

static void du_dir(struct du *d, int dfd, int depth)
{
	DIR *dir = fdopendir(dfd);
	struct dirent *e;

	if (!dir) {
		close(dfd);
		d->partial = true;
		return;
	}
	while ((e = readdir(dir))) {
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (++d->entries > DISK_MAX_ENTRIES) {
			d->partial = true;
			break;
		}
		if (fstatat(dirfd(dir), e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
			continue;
		if (!S_ISDIR(st.st_mode) && st.st_nlink > 1 && du_seen(d, st.st_dev, st.st_ino))
			continue;
		d->bytes += (uint64_t)st.st_blocks * 512;
		if (S_ISDIR(st.st_mode)) {
			int fd;

			if (depth >= 64) {
				d->partial = true;
				continue;
			}
			fd = openat(dirfd(dir), e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (fd < 0)
				d->partial = true;
			else
				du_dir(d, fd, depth + 1);
		}
	}
	closedir(dir);
}

static void du_tree(struct du *d, const char *path)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

	if (fd < 0)
		return;
	if (!fstat(fd, &st))
		d->bytes += (uint64_t)st.st_blocks * 512;
	du_dir(d, fd, 0);
}

/* Bytes used by the root upper and the cow uppers of this cell; *partial when the walk was cut short. */
static uint64_t disk_usage(const struct supervisor *sup, bool *partial)
{
	struct du d = { 0 };
	char path[700];

	snprintf(path, sizeof path, "%s/upper", sup->data_dir);
	du_tree(&d, path);
	snprintf(path, sizeof path, "%s/cow", sup->data_dir);
	du_tree(&d, path);
	free(d.seen);
	*partial = d.partial;
	return d.bytes;
}

/* Re-evaluate the soft cap; emits disk_exceeded on the transition over it. */
static void disk_check(struct supervisor *sup)
{
	uint64_t max = sup->spec->limit_set[JUNO_LIMIT_DISK] ? sup->spec->limit[JUNO_LIMIT_DISK] : 0, used;
	bool partial, over;
	char fields[96];

	sup->disk_check_ms = juno_now_ms();
	if (!max)
		return;
	used = disk_usage(sup, &partial);
	over = used > max;
	if (over && !sup->disk_over) {
		snprintf(fields, sizeof fields, "\"disk\":%llu,\"max\":%llu", (unsigned long long)used, (unsigned long long)max);
		emit_event(sup, "disk_exceeded", fields, false);
	}
	sup->disk_over = over;
}

/* An exec into a cell whose policy forbids it: log it, tell subscribers, refuse. 1 when refused. */
static int exec_gate(struct supervisor *sup, int fd, const struct rctx *ctx)
{
	static const char note[] = "juno: policy denied: exec: not allowed by the cell's policy\n";

	if (sup->disk_over) {
		disk_check(sup);	/* usage may have dropped */
		if (sup->disk_over) {
			rep_error(fd, ctx, EDQUOT, "disk-max exceeded: exec refused until usage drops");
			return 1;
		}
	}
	if (juno_policy_exec_allowed(sup->spec))
		return 0;
	log_write(sup, note, sizeof note - 1);
	emit_event(sup, "policy_denied", "\"op\":\"exec\",\"key\":\"exec\"", false);
	rep_error(fd, ctx, EKEYREJECTED, note + 6);
	return 1;
}

static void v1_ok(int fd, const struct rctx *c, const char *fields, int passed_fd)
{
	struct jbuf b = { 0 };

	jb_head(&b, c, 1);
	if (fields && *fields) {
		jb_raw(&b, ",");
		jb_raw(&b, fields);
	}
	jb_raw(&b, "}");
	if (!b.err)
		send_frame(fd, &b, passed_fd);
	jb_free(&b);
}

/* 0 when frozen (the caller then keeps the connection), else the error already answered */
static int freeze_cell(struct supervisor *sup, int fd, const struct rctx *ctx)
{
	uint64_t end;
	char msg[160];
	int rc;

	if (!sup->cell || !sup->cell->cgroup) {
		snprintf(msg, sizeof msg, "cell '%s' %s", sup->name, sup->cell ?
			 "runs without a cgroup, so it cannot be frozen; stop it first" :
			 "is between restarts; stop it first");
		v1_error(fd, ctx, "NOT_STOPPED", 0, msg);
		return -1;
	}
	if (sup->freeze_fd >= 0) {
		v1_error(fd, ctx, NULL, EBUSY, "cell is already frozen by another snapshot");
		return -1;
	}
	rc = cg_put(sup->cell->cgroup, "cgroup.freeze", "1");
	if (rc) {
		v1_error(fd, ctx, NULL, -rc, "cannot write cgroup.freeze");
		return -1;
	}
	for (end = juno_now_ms() + 5000; !cg_frozen(sup->cell->cgroup); usleep(2000)) {
		if (juno_now_ms() >= end) {
			cg_put(sup->cell->cgroup, "cgroup.freeze", "0");
			v1_error(fd, ctx, NULL, ETIMEDOUT, "the cell did not freeze within 5 s");
			return -1;
		}
	}
	v1_ok(fd, ctx, NULL, -1);
	sup->freeze_fd = fd;
	sup->freeze_until_ms = juno_now_ms() + JUNO_FREEZE_MAX_MS;
	return 0;
}

/* --- request handlers: one forked helper per exec or log request --- */

/* Legacy exec request: flag byte (1 tty, 2 user), optional "uid:gid", then NUL-separated argv. */
#define EXEC_FLAG_TTY 1
#define EXEC_FLAG_USER 2

struct exec_req {
	char **argv;
	int argc;
	int tty, has_user, uid, gid;
	int fds[3];		/* stdin, stdout, stderr; -1 when absent */
};

static void exec_req_free(struct exec_req *r)
{
	for (int i = 0; i < r->argc; i++)
		free(r->argv[i]);
	free(r->argv);
}

int juno_exec_caller_fd = -1;
const char *juno_cell_name_hint;

static void __attribute__((noreturn))
handle_exec(struct supervisor *sup, int client_fd, const struct rctx *ctx, struct exec_req *req)
{
	int status = 0, rc;
	char fields[64];

	if (!sup->cell) {
		rep_error(client_fd, ctx, ESRCH, "cell is not running");
		_exit(1);
	}
	if (req->has_user)
		juno_cell_set_exec_user(sup->cell, req->uid, req->gid);

	if (req->tty) {
		int master, done;

		rc = juno_cell_exec_tty(sup->cell, req->argv, &master, &done);
		if (rc < 0) {
			rep_error(client_fd, ctx, -rc, juno_error());
			_exit(0);
		}
		if (ctx->v1)
			v1_ok(client_fd, ctx, "\"tty\":true", master);
		else
			reply_with_fd(client_fd, master);
		close(master);
		rc = juno_cell_exec_wait(sup->cell, done, &status);
		if (rc < 0)
			rep_error(client_fd, ctx, -rc, "exec wait failed");
		else if (ctx->v1) {
			snprintf(fields, sizeof fields, "\"status\":%d", status);
			v1_ok(client_fd, ctx, fields, -1);
		} else {
			reply(client_fd, rc, &status, sizeof status);
		}
		_exit(0);
	}

	for (int i = 0; i < 3; i++)
		dup2(req->fds[i], i);
	juno_exec_caller_fd = client_fd;
	rc = juno_cell_exec(sup->cell, req->argv, &status);
	if (rc < 0)
		rep_error(client_fd, ctx, -rc, juno_error());
	else if (ctx->v1) {
		snprintf(fields, sizeof fields, "\"status\":%d", status);
		v1_ok(client_fd, ctx, fields, -1);
	} else {
		reply(client_fd, 0, &status, sizeof status);
	}
	_exit(0);
}

/* Stream the log as (u32 length, bytes) chunks ended by a zero length; a follower notices its
 * client hanging up and follows the file across a rotation. v1 first sends an ok frame. */
static void __attribute__((noreturn))
handle_logs(struct supervisor *sup, int client_fd, const struct rctx *ctx, int follow)
{
	char buf[4096];
	int log_fd = openat(sup->data_fd, "log", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	pid_t parent = getppid();
	int final_drain = 0;
	uint32_t end_marker = 0;

	if (ctx->v1)
		v1_ok(client_fd, ctx, "\"stream\":\"chunks\"", -1);
	while (log_fd >= 0) {
		ssize_t got = read(log_fd, buf, sizeof buf);
		struct stat open_st, current_st;
		char probe;

		if (got > 0) {
			uint32_t chunk_len = got;

			if (send(client_fd, &chunk_len, 4, MSG_NOSIGNAL) != 4 ||
			    send(client_fd, buf, got, MSG_NOSIGNAL) != got)
				_exit(0);
			continue;
		}
		if (!follow || final_drain)
			break;
		if (recv(client_fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT) == 0)
			_exit(0);	/* the follower hung up */
		if (getppid() != parent) {	/* supervisor gone: one last drain */
			final_drain = 1;
			continue;
		}
		if (fstat(log_fd, &open_st) == 0 &&
		    fstatat(sup->data_fd, "log", &current_st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    open_st.st_ino != current_st.st_ino) {	/* rotated away: follow the new file */
			close(log_fd);
			log_fd = openat(sup->data_fd, "log", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
			continue;
		}
		usleep(50000);
	}
	send(client_fd, &end_marker, 4, MSG_NOSIGNAL);
	_exit(0);
}

static void spawn_handler(struct supervisor *sup, int client_fd, int op, const struct rctx *ctx,
	struct exec_req *req, int follow)
{
	pid_t pid;

	if (sup->handler_count >= MAX_HANDLERS) {
		rep_error(client_fd, ctx, EBUSY, "too many requests in flight");
		return;
	}
	if (op == CTL_LOGS) {
		int followers = 0;

		for (int i = 0; i < sup->handler_count; i++)
			followers += sup->handler_kind[i] == CTL_LOGS;
		if (followers >= MAX_FOLLOWERS) {
			rep_error(client_fd, ctx, EBUSY, "too many log followers");
			return;
		}
	}

	pid = fork();
	if (pid < 0) {
		rep_error(client_fd, ctx, errno, NULL);
		return;
	}
	if (pid == 0) {
		fcntl(client_fd, F_SETFL, 0);
		close(sup->listen_fd);
		close(sup->lock_fd);
		for (int i = 0; i < sup->client_count; i++) {
			if (sup->clients[i].fd != client_fd) {
				for (int j = 0; j < sup->clients[i].nfds; j++) {
					int keep = 0;

					for (int k = 0; k < 3; k++)
						keep |= req && sup->clients[i].fds[j] == req->fds[k];
					if (!keep)
						close(sup->clients[i].fds[j]);
				}
				close(sup->clients[i].fd);
			}
		}
		for (int i = 0; i < sup->nsubs; i++)
			close(sup->subs[i].fd);
		if (sup->log_pipe[0] >= 0)
			close(sup->log_pipe[0]);

		if (op == CTL_EXEC)
			handle_exec(sup, client_fd, ctx, req);
		handle_logs(sup, client_fd, ctx, follow);
	}
	sup->handler_kind[sup->handler_count] = op;
	sup->handlers[sup->handler_count++] = pid;
}

/* Legacy exec payload into a request; fds are the first three received. */
static int exec_req_legacy(struct exec_req *r, const char *payload, size_t payload_len, const int *fds, int nfds)
{
	size_t pos = 1;

	r->tty = payload_len > 0 && (payload[0] & EXEC_FLAG_TTY);
	if (!r->tty && nfds < 3)
		return -ESRCH;
	if (payload_len > 0 && (payload[0] & EXEC_FLAG_USER)) {
		if (sscanf(payload + pos, "%d:%d", &r->uid, &r->gid) == 2)
			r->has_user = 1;
		pos += strnlen(payload + pos, payload_len - pos) + 1;
	}
	while (pos < payload_len) {
		size_t arg_len = strnlen(payload + pos, payload_len - pos);

		juno_append(&r->argv, &r->argc, strndup(payload + pos, arg_len));
		pos += arg_len + 1;
	}
	for (int i = 0; i < 3 && i < nfds; i++)
		r->fds[i] = fds[i];
	return 0;
}

static void dispatch_legacy(struct supervisor *sup, struct ctl_client *client)
{
	int op = client->buf[4];
	char *payload = (char *)client->buf + 5;
	size_t payload_len = client->need - 5;
	int fd = client->fd;
	struct rctx ctx = { .v1 = 0, .id = -1 };
	char text[512];

	switch (op) {
	case CTL_STATUS:
		reply(fd, 0, text, format_status(sup, text, sizeof text));
		break;
	case CTL_STOP: {
		uint32_t grace_ms = DEFAULT_STOP_GRACE_MS;

		if (payload_len >= 4)
			memcpy(&grace_ms, payload, 4);
		begin_stop(sup, grace_ms);
		reply(fd, 0, NULL, 0);
		break;
	}
	case CTL_KILL: {
		int32_t sig = 0;

		if (payload_len >= 4)
			memcpy(&sig, payload, 4);
		if (sig < 1 || sig > 64)
			reply(fd, -EINVAL, NULL, 0);
		else
			reply(fd, sup->cell ? juno_cell_kill(sup->cell, sig) : -ESRCH, NULL, 0);
		break;
	}
	case CTL_EXEC: {
		struct exec_req req = { .fds = { -1, -1, -1 } };

		if (exec_gate(sup, fd, &ctx))
			break;
		if (exec_req_legacy(&req, payload, payload_len, client->fds, client->nfds) < 0)
			reply(fd, -ESRCH, "cell is not running", 19);
		else
			spawn_handler(sup, fd, op, &ctx, &req, 0);
		exec_req_free(&req);
		break;
	}
	case CTL_LOGS:
		spawn_handler(sup, fd, op, &ctx, NULL, payload_len > 0 && payload[0]);
		break;
	default:
		reply(fd, -EINVAL, NULL, 0);
	}
}

static const char broker_hello[] =
	"{\"ok\":true,\"v\":1,\"caps\":[\"start\",\"list\",\"status\",\"stop\",\"kill\",\"exec\",\"exec_tty\",\"logs\",\"subscribe\",\"remove\",\"snapshot\",\"fork\",\"restore\",\"fd_passing\"]}";

static const char hello_reply[] =
	"{\"ok\":true,\"v\":1,\"caps\":[\"status\",\"stop\",\"kill\",\"exec\",\"exec_tty\",\"logs\",\"subscribe\",\"fd_passing\"]}";

/* A slot name's index into the received fds; -1 when absent, -2 when out of range. */
static int fd_slot(const struct json *slots, const char *name, int nfds)
{
	long long idx;

	if (!json_get_int(slots, name, &idx))
		return -1;
	return idx < 0 || idx >= nfds ? -2 : (int)idx;
}

/* Fill an exec request from a v1 frame; returns 0 or sets code/message and returns an errno. */
static int exec_req_v1(struct exec_req *r, const struct json *frame, int is_tty, const int *fds, int nfds,
	const char **code, const char **msg)
{
	const struct json *argv = json_get(frame, "argv"), *user = json_get(frame, "user");
	const struct json *slots = json_get(frame, "fds");

	r->tty = is_tty;
	if (!argv || argv->type != JSON_ARR || !argv->child) {
		*msg = "argv must be a non-empty array of strings";
		return EINVAL;
	}
	for (const struct json *a = argv->child; a; a = a->next) {
		if (a->type != JSON_STR) {
			*msg = "argv must be an array of strings";
			return EINVAL;
		}
		if (juno_append(&r->argv, &r->argc, strdup(a->s)))
			return ENOMEM;
	}
	if (user) {
		long long uid, gid;

		if (user->type != JSON_OBJ || !json_get_int(user, "uid", &uid) || !json_get_int(user, "gid", &gid) ||
		    uid < 0 || gid < 0 || uid > INT32_MAX || gid > INT32_MAX) {
			*msg = "user must be {\"uid\":N,\"gid\":N}";
			return EINVAL;
		}
		r->has_user = 1;
		r->uid = uid;
		r->gid = gid;
	}
	if (!is_tty) {
		static const char *const names[3] = { "stdin", "stdout", "stderr" };

		if (!slots || slots->type != JSON_OBJ) {
			*code = "NO_FDS";
			*msg = "exec needs \"fds\" slots (stdin, stdout, stderr) and a transport that passes fds";
			return EBADF;
		}
		for (int i = 0; i < 3; i++) {
			int s = fd_slot(slots, names[i], nfds);

			if (s == -1) {
				*code = "NO_FDS";
				*msg = "fd slot missing";
				return EBADF;
			}
			if (s == -2) {
				*code = "NO_FDS";
				*msg = "fd slot names an fd that was not passed";
				return EBADF;
			}
			r->fds[i] = fds[s];
		}
	}
	return 0;
}

/* A sub-broker request runs in a forked helper that holds only its client's descriptors. */
static void spawn_broker(struct supervisor *sup, struct ctl_client *client, const struct rctx *ctx)
{
	int broker = 0;
	pid_t pid;

	for (int i = 0; i < sup->handler_count; i++)
		broker += sup->handler_kind[i] == CTL_BROKER;
	if (sup->handler_count >= MAX_HANDLERS || broker >= MAX_BROKER_HANDLERS) {
		v1_error(client->fd, ctx, NULL, EBUSY, "too many requests in flight");
		return;
	}
	pid = fork();
	if (pid < 0) {
		v1_error(client->fd, ctx, NULL, errno, NULL);
		return;
	}
	if (pid == 0) {
		long max = sysconf(_SC_OPEN_MAX);

		signal(SIGTERM, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGHUP, SIG_DFL);
		if (max > 4096 || max < 0)
			max = 4096;
		for (int fd = 3; fd < max; fd++) {	/* the lock, sockets and pipes stay the supervisor's */
			int keep = fd == client->fd;

			for (int i = 0; i < client->nfds; i++)
				keep |= fd == client->fds[i];
			if (!keep)
				close(fd);
		}
		juno_deleg_serve(sup->spec, sup->name, client->fd, (const char *)client->buf + 4, client->need - 4,
			client->fds, client->nfds);
	}
	sup->handler_kind[sup->handler_count] = CTL_BROKER;
	sup->handlers[sup->handler_count++] = pid;
}

/* Returns 1 when the connection is finished, 0 to keep reading frames (after the hello). */
static int dispatch_v1(struct supervisor *sup, struct ctl_client *client)
{
	const char *body = (const char *)client->buf + 4;
	size_t body_len = client->need - 4;
	int fd = client->fd;
	struct rctx ctx = { .v1 = 1, .id = -1 };
	static const struct json_limits limits = { .depth = 6, .size = MAX_REQUEST, .nodes = 512 };
	struct json *frame = NULL;
	char err[96], fields[320];
	const char *op;
	long long v, id;
	int rc;

	rc = json_parse(body, body_len, &limits, &frame, err, sizeof err);
	if (rc < 0 || frame->type != JSON_OBJ) {
		v1_error(fd, &ctx, rc == -E2BIG ? "TOO_BIG" : "BAD_FRAME", 0, rc < 0 ? err : "frame must be an object");
		json_free(frame);
		return 1;
	}
	if (json_get_int(frame, "id", &id))
		ctx.id = id;

	if (!client->hello) {	/* hello: the first frame, no op */
		if (json_get(frame, "op") || !json_get_int(frame, "v", &v)) {
			v1_error(fd, &ctx, "NO_HELLO", 0, "send a hello frame {\"v\":1,\"caps\":[...]} first");
			json_free(frame);
			return 1;
		}
		if (v != 1) {
			v1_error(fd, &ctx, "BAD_VERSION", 0, "this server speaks protocol version 1");
			json_free(frame);
			return 1;
		}
		client->hello = 1;
		for (int i = 0; i < client->nfds; i++)
			close(client->fds[i]);
		client->nfds = 0;
		{
			struct jbuf b = { 0 };

			jb_raw(&b, client->broker ? broker_hello : hello_reply);
			send_frame(fd, &b, -1);
			jb_free(&b);
		}
		json_free(frame);
		return 0;
	}

	op = json_get_str(frame, "op");
	if (!op || ctx.id < 0) {
		v1_error(fd, &ctx, "BAD_FRAME", 0, "request needs integer \"id\" and string \"op\"");
		json_free(frame);
		return 1;
	}

	if (client->broker && (strcmp(op, "subscribe") || json_get(frame, "name"))) {
		spawn_broker(sup, client, &ctx);
		json_free(frame);
		return 1;
	}
	if (!strcmp(op, "status")) {
		bool partial;
		uint64_t disk = disk_usage(sup, &partial);

		snprintf(fields, sizeof fields,
			"\"state\":\"%s\",\"pid\":%d,\"supervisor\":%d,\"started\":%ld,\"restarts\":%d,\"exit\":%d,\"disk\":%llu%s",
			state_name(sup), sup->cell ? juno_cell_pid(sup->cell) : 0, getpid(), (long)sup->started,
			sup->restarts, sup->last_exit, (unsigned long long)disk, partial ? ",\"disk_partial\":true" : "");
		v1_ok(fd, &ctx, fields, -1);
	} else if (!strcmp(op, "stop")) {
		long long grace = DEFAULT_STOP_GRACE_MS;

		if (json_get(frame, "grace_ms") && (!json_get_int(frame, "grace_ms", &grace) || grace < 0 || grace > 3600000))
			v1_error(fd, &ctx, NULL, EINVAL, "grace_ms must be an integer in 0..3600000");
		else {
			begin_stop(sup, grace);
			v1_ok(fd, &ctx, NULL, -1);
		}
	} else if (!strcmp(op, "kill")) {
		long long sig;

		if (!json_get_int(frame, "sig", &sig) || sig < 1 || sig > 64)
			v1_error(fd, &ctx, NULL, EINVAL, "sig must be an integer in 1..64");
		else if (!sup->cell)
			v1_error(fd, &ctx, NULL, ESRCH, "cell is not running");
		else if ((rc = juno_cell_kill(sup->cell, sig)) < 0)
			v1_error(fd, &ctx, NULL, -rc, NULL);
		else
			v1_ok(fd, &ctx, NULL, -1);
	} else if (!strcmp(op, "exec") || !strcmp(op, "exec_tty")) {
		struct exec_req req = { .fds = { -1, -1, -1 } };
		const char *code = NULL, *msg = NULL;

		if (exec_gate(sup, fd, &ctx)) {
			json_free(frame);
			return 1;
		}
		rc = exec_req_v1(&req, frame, op[4] != 0, client->fds, client->nfds, &code, &msg);
		if (rc)
			v1_error(fd, &ctx, code, rc, msg);
		else
			spawn_handler(sup, fd, CTL_EXEC, &ctx, &req, 0);
		exec_req_free(&req);
	} else if (!strcmp(op, "logs")) {
		const struct json *follow = json_get(frame, "follow");

		if (follow && follow->type != JSON_BOOL)
			v1_error(fd, &ctx, NULL, EINVAL, "follow must be a boolean");
		else
			spawn_handler(sup, fd, CTL_LOGS, &ctx, NULL, follow && follow->b);
	} else if (!strcmp(op, "freeze")) {
		if (!freeze_cell(sup, fd, &ctx))
			client->fd = -1;	/* the connection now holds the freeze */
	} else if (!strcmp(op, "subscribe")) {
		const struct json *want_log = json_get(frame, "log");

		if (want_log && want_log->type != JSON_BOOL) {
			v1_error(fd, &ctx, NULL, EINVAL, "log must be a boolean");
		} else if (sup->nsubs >= MAX_SUBS) {
			v1_error(fd, &ctx, NULL, EBUSY, "too many subscribers");
		} else {
			struct subscriber *sub = &sup->subs[sup->nsubs];

			sub->q = malloc(SUB_QUEUE_MAX);
			if (!sub->q) {
				v1_error(fd, &ctx, NULL, ENOMEM, NULL);
			} else {
				snprintf(fields, sizeof fields,
					"\"stream\":\"events\",\"state\":\"%s\",\"pid\":%d,\"restarts\":%d",
					state_name(sup), sup->cell ? juno_cell_pid(sup->cell) : 0, sup->restarts);
				v1_ok(fd, &ctx, fields, -1);
				sub->fd = fd;	/* the connection now belongs to the subscriber */
				sub->want_log = want_log && want_log->b;
				sub->children_only = client->broker;
				sub->dropped = 0;
				sub->qlen = 0;
				sup->nwant_log += sub->want_log;
				sup->nsubs++;
				client->fd = -1;
			}
		}
	} else {
		v1_error(fd, &ctx, "UNKNOWN_OP", 0, "unknown op");
	}
	json_free(frame);
	return 1;
}

/* '{' (0x7b) can never be a legacy op byte, so the first byte tells the dialects apart. */
static int dispatch(struct supervisor *sup, struct ctl_client *client)
{
	if (client->buf[4] == '{')
		return dispatch_v1(sup, client);
	if (client->broker) {
		struct rctx ctx = { .v1 = 1, .id = -1 };

		v1_error(client->fd, &ctx, "BAD_FRAME", 0, "the broker speaks protocol v1 only");
		return 1;
	}
	if (client->hello) {
		struct rctx ctx = { .v1 = 1, .id = -1 };

		v1_error(client->fd, &ctx, "BAD_FRAME", 0, "binary op after hello");
		return 1;
	}
	dispatch_legacy(sup, client);
	return 1;
}

static void client_close(struct supervisor *sup, int index)
{
	struct ctl_client *client = &sup->clients[index];

	for (int i = 0; i < client->nfds; i++)
		close(client->fds[i]);
	if (client->fd >= 0)
		close(client->fd);
	free(client->buf);
	*client = sup->clients[--sup->client_count];
}

/* Keep the fds that arrived with the request (up to the limit), close the rest. */
static void collect_client_fds(struct ctl_client *client, const struct msghdr *msg)
{
	for (struct cmsghdr *cmsg = CMSG_FIRSTHDR((struct msghdr *)msg); cmsg;
	     cmsg = CMSG_NXTHDR((struct msghdr *)msg, cmsg)) {
		int received[MAX_CLIENT_FDS];
		int count;

		if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS)
			continue;
		count = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
		memcpy(received, CMSG_DATA(cmsg), sizeof(int) * (count > MAX_CLIENT_FDS ? MAX_CLIENT_FDS : count));
		for (int i = 0; i < count; i++) {
			if (i < MAX_CLIENT_FDS && client->nfds < MAX_CLIENT_FDS)
				client->fds[client->nfds++] = received[i];
			else if (i < MAX_CLIENT_FDS)
				close(received[i]);
		}
	}
}

/* returns 1 when the client is finished (answered, bad, or gone) */
static int client_read(struct supervisor *sup, struct ctl_client *client)
{
	for (;;) {
		char control[CMSG_SPACE(sizeof(int) * MAX_CLIENT_FDS)];
		size_t want = (client->have < 4 ? 4 : client->need) - client->have;
		struct iovec iov;
		struct msghdr msg;
		ssize_t got;

		if (!client->buf && !(client->buf = malloc(MAX_REQUEST + 8)))
			return 1;
		iov = (struct iovec){ client->buf + client->have, want };
		msg = (struct msghdr){
			.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control,
		};
		got = recvmsg(client->fd, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
		if (got < 0)
			return errno == EAGAIN || errno == EINTR ? 0 : 1;
		if (got == 0)
			return 1;

		collect_client_fds(client, &msg);
		client->last_ms = juno_now_ms();
		if (msg.msg_flags & MSG_CTRUNC) {	/* more fds than the control buffer holds */
			struct rctx ctx = { .v1 = 1, .id = -1 };

			if (client->hello || (client->have > 4 && client->buf[4] == '{'))
				v1_error(client->fd, &ctx, "BAD_FRAME", 0, "too many file descriptors");
			else
				reply(client->fd, -EINVAL, NULL, 0);
			return 1;
		}
		client->have += got;

		if (client->have >= 4 && !client->need) {
			uint32_t length;

			memcpy(&length, client->buf, 4);
			if (length < 1 || length > MAX_REQUEST) {	/* checked before anything is added to it */
				if (client->hello) {
					struct rctx ctx = { .v1 = 1, .id = -1 };

					v1_error(client->fd, &ctx, "TOO_BIG", 0, "frame length out of range");
				}
				return 1;
			}
			client->need = 4 + (size_t)length;
		}
		if (client->need && client->have >= client->need) {
			if (dispatch(sup, client))
				return 1;
			client->have = client->need = 0;
		}
	}
}

static int peer_is_us(int fd)
{
	struct ucred cred;
	socklen_t len = sizeof cred;

	return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 && cred.uid == geteuid();
}

static int bind_socket(struct supervisor *sup)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char via_fd[64];
	mode_t old_umask;
	int rc = 0;

	/* the verified directory fd names the directory; the real path is only for clients */
	snprintf(via_fd, sizeof via_fd, "/proc/self/fd/%d/sock", sup->runtime_fd);
	if (strlen(via_fd) >= sizeof addr.sun_path)
		return -ENAMETOOLONG;
	memcpy(addr.sun_path, via_fd, strlen(via_fd) + 1);

	unlinkat(sup->runtime_fd, "sock", 0);
	if (sup->listen_fd >= 0)
		close(sup->listen_fd);

	old_umask = umask(077);	/* only for the socket: payloads keep the caller's umask */
	sup->listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (sup->listen_fd < 0 || bind(sup->listen_fd, (struct sockaddr *)&addr, sizeof addr) < 0 ||
	    fchmodat(sup->runtime_fd, "sock", 0600, 0) < 0 || listen(sup->listen_fd, 16) < 0)
		rc = -errno;
	umask(old_umask);
	return rc;
}

static int bind_bsocket(struct supervisor *sup)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char via_fd[64];
	mode_t old_umask;
	int rc = 0;

	snprintf(via_fd, sizeof via_fd, "/proc/self/fd/%d/bsock", sup->runtime_fd);
	memcpy(addr.sun_path, via_fd, strlen(via_fd) + 1);
	unlinkat(sup->runtime_fd, "bsock", 0);
	old_umask = umask(077);
	sup->blisten_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	/* owner-only: the cell's mapped uid is our host uid; accept_clients checks the peer too */
	if (sup->blisten_fd < 0 || bind(sup->blisten_fd, (struct sockaddr *)&addr, sizeof addr) < 0 ||
	    fchmodat(sup->runtime_fd, "bsock", 0600, 0) < 0 || listen(sup->blisten_fd, 16) < 0)
		rc = -errno;
	umask(old_umask);
	return rc;
}

static int exit_code(juno_cell *cell, int wait_status)
{
	if (juno_cell_timed_out(cell))
		return EXIT_TIMED_OUT;
	return WIFEXITED(wait_status) ? WEXITSTATUS(wait_status) : 128 + WTERMSIG(wait_status);
}

/* Tell the launching process how the start went: i32 status, then an optional message. */
static void report_start(int report_fd, int rc, const char *msg)
{
	int32_t status = rc;
	size_t len = msg ? strlen(msg) : 0;

	if (report_fd < 0)
		return;
	if (write(report_fd, &status, 4) < 0 || (len && write(report_fd, msg, len) < 0))
		return;
	close(report_fd);
}

/* Verify and open the runtime and data directories, take the cell's lock. */
static int open_state(struct supervisor *sup, int report_fd)
{
	char err[600];
	struct stat st;
	int rc;

	if (juno_dirs(sup->name, sup->runtime_dir, sup->data_dir, sizeof sup->runtime_dir) < 0) {
		report_start(report_fd, -EINVAL, "cannot determine state directories");
		return -EINVAL;
	}
	if (strlen(sup->runtime_dir) + 5 > SOCKET_PATH_MAX) {
		snprintf(err, sizeof err, "control socket path too long (%zu bytes, the limit is %zu): %.200s/sock",
			strlen(sup->runtime_dir) + 5, (size_t)SOCKET_PATH_MAX, sup->runtime_dir);
		report_start(report_fd, -ENAMETOOLONG, err);
		juno_seterr("%s", err);
		return -ENAMETOOLONG;
	}

	rc = juno_mkdir_secure(sup->runtime_dir, 2);
	if (!rc)
		rc = juno_mkdir_secure(sup->data_dir, 2);
	if (rc) {
		snprintf(err, sizeof err, "%s", juno_error()[0] ? juno_error() : "create state directories failed");
		report_start(report_fd, rc, err);
		return rc;
	}

	sup->runtime_fd = open(sup->runtime_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	sup->data_fd = open(sup->data_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (sup->runtime_fd < 0 || sup->data_fd < 0) {
		rc = -errno;
		report_start(report_fd, rc, "open state directories");
		return rc;
	}
	fstat(sup->runtime_fd, &st);
	sup->runtime_ino = st.st_ino;

	sup->lock_fd = openat(sup->runtime_fd, "lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (sup->lock_fd < 0 || flock(sup->lock_fd, LOCK_EX | LOCK_NB) < 0) {
		snprintf(err, sizeof err, "cell '%s' already exists", sup->name);
		juno_seterr("%s", err);
		report_start(report_fd, -EEXIST, err);
		return -EEXIST;
	}
	return 0;
}

/* Route the payload's output: detached cells write into a pipe the supervisor drains into the
 * log; foreground cells are teed to the terminal as well. */
static int setup_output(struct supervisor *sup, int detach, int report_fd)
{
	if (detach) {
		/* only the supervisor touches the log file */
		int nul = open("/dev/null", O_RDWR | O_CLOEXEC);

		if (nul < 0 || pipe2(sup->log_pipe, O_CLOEXEC) < 0) {
			int rc = -errno;

			report_start(report_fd, rc, "open the log pipe");
			return rc;
		}
		fcntl(sup->log_pipe[0], F_SETFL, O_NONBLOCK);
		juno_spec_set_stdio(sup->spec, nul, sup->log_pipe[1], sup->log_pipe[1]);
		dup2(nul, 0);
		dup2(sup->log_pipe[1], 1);
		dup2(sup->log_pipe[1], 2);
		return 0;
	}

	/* foreground: tee the payload's stdout and stderr to our own and to the log */
	{
		int out_pipe[2], err_pipe[2];

		if (pipe2(out_pipe, O_CLOEXEC | O_NONBLOCK) < 0 || pipe2(err_pipe, O_CLOEXEC | O_NONBLOCK) < 0)
			return -errno;
		sup->tee_out[0] = out_pipe[0];
		sup->tee_out[1] = out_pipe[1];
		sup->tee_err[0] = err_pipe[0];
		sup->tee_err[1] = err_pipe[1];
		juno_spec_set_stdio(sup->spec, -1, out_pipe[1], err_pipe[1]);
	}
	return 0;
}

static void install_signal_handlers(void)
{
	struct sigaction action = { .sa_handler = on_term };

	sigemptyset(&action.sa_mask);
	sigaction(SIGTERM, &action, NULL);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGHUP, &action, NULL);
}

static void drain_output(struct supervisor *sup)
{
	if (sup->tee_out[0] >= 0) {
		pump_output(sup, sup->tee_out[0], 1);
		pump_output(sup, sup->tee_err[0], 2);
	}
	if (sup->log_pipe[0] >= 0)
		pump_output(sup, sup->log_pipe[0], -1);
}

/* The runtime directory may have been removed under us: nothing could manage the cell then. */
static void check_state_dir(struct supervisor *sup)
{
	struct stat st;

	if (sup->state_gone)
		return;
	if (fstatat(AT_FDCWD, sup->runtime_dir, &st, AT_SYMLINK_NOFOLLOW) < 0 || st.st_ino != sup->runtime_ino) {
		static const char message[] = "supervisor: runtime state removed, stopping the cell\n";

		sup->state_gone = true;
		log_write(sup, message, sizeof message - 1);
		begin_stop(sup, STATE_GONE_GRACE_MS);
	} else if (fstatat(sup->runtime_fd, "sock", &st, AT_SYMLINK_NOFOLLOW) < 0) {
		bind_socket(sup);
	}
}

static void accept_clients(struct supervisor *sup, int listen_fd, int broker)
{
	int fd;

	while ((fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK)) >= 0) {
		if (sup->client_count >= MAX_CLIENTS || !peer_is_us(fd)) {
			close(fd);
			continue;
		}
		sup->clients[sup->client_count++] = (struct ctl_client){ .fd = fd, .broker = broker,
			.born_ms = juno_now_ms(), .last_ms = juno_now_ms() };
	}
}

static void reap_handlers(struct supervisor *sup)
{
	for (int i = 0; i < sup->handler_count; i++) {
		if (waitpid(sup->handlers[i], NULL, WNOHANG) > 0) {
			if (sup->handler_kind[i] == CTL_EXEC)
				sup->disk_check_ms = 0;	/* an exec ended: check below */
			sup->handler_kind[i] = sup->handler_kind[sup->handler_count - 1];
			sup->handlers[i--] = sup->handlers[--sup->handler_count];
		}
	}
}

/* One poll round: wait for control clients, payload output or the cell exiting. */
static void poll_and_service(struct supervisor *sup, uint64_t now)
{
	struct pollfd fds[POLL_FIXED_SLOTS + MAX_CLIENTS + MAX_SUBS + 2];
	int nfds = POLL_FIXED_SLOTS + sup->client_count;
	int nsubs = sup->nsubs, client_slots, freeze_slot, bl_slot;
	int timeout_ms = POLL_IDLE_MS;

	for (int i = sup->client_count - 1; i >= 0; i--) {
		if (now - sup->clients[i].born_ms > CLIENT_TIMEOUT_MS || now - sup->clients[i].last_ms > CLIENT_IDLE_MS)
			client_close(sup, i);
	}
	nfds = POLL_FIXED_SLOTS + sup->client_count;
	client_slots = sup->client_count;

	fds[0] = (struct pollfd){ sup->listen_fd, POLLIN, 0 };
	fds[1] = (struct pollfd){ sup->cell ? juno_cell_fd(sup->cell) : -1, POLLIN, 0 };
	fds[2] = (struct pollfd){ sup->tee_out[0], POLLIN, 0 };
	fds[3] = (struct pollfd){ sup->tee_err[0], POLLIN, 0 };
	fds[4] = (struct pollfd){ sup->log_pipe[0], POLLIN, 0 };
	for (int i = 0; i < sup->client_count; i++)
		fds[POLL_FIXED_SLOTS + i] = (struct pollfd){ sup->clients[i].fd, POLLIN, 0 };

	for (int i = 0; i < nsubs; i++)
		fds[nfds + i] = (struct pollfd){ sup->subs[i].fd, POLLIN | (sup->subs[i].qlen ? POLLOUT : 0), 0 };
	nfds += nsubs;
	freeze_slot = nfds++;
	fds[freeze_slot] = (struct pollfd){ sup->freeze_fd, POLLIN, 0 };
	bl_slot = nfds++;
	fds[bl_slot] = (struct pollfd){ sup->blisten_fd, POLLIN, 0 };

	if (sup->handler_count || sup->client_count || nsubs)
		timeout_ms = POLL_BUSY_MS;
	if (sup->stopping && sup->cell && sup->kill_at_ms > now && (int)(sup->kill_at_ms - now) < timeout_ms)
		timeout_ms = sup->kill_at_ms - now;
	if (sup->restart_at_ms && !sup->cell)
		timeout_ms = sup->restart_at_ms > now ? (int)(sup->restart_at_ms - now) : 0;
	poll(fds, nfds, timeout_ms);

	drain_output(sup);
	for (int i = sup->client_count - 1; i >= 0; i--) {
		struct pollfd *slot = &fds[POLL_FIXED_SLOTS + i];

		if (slot->fd == sup->clients[i].fd && (slot->revents & (POLLIN | POLLHUP | POLLERR)) &&
		    client_read(sup, &sup->clients[i]))
			client_close(sup, i);
	}
	for (int i = nsubs - 1; i >= 0; i--) {
		struct pollfd *slot = &fds[POLL_FIXED_SLOTS + client_slots + i];
		char sink[256];

		if (i >= sup->nsubs || slot->fd != sup->subs[i].fd)
			continue;	/* closed while emitting */
		if (((slot->revents & POLLIN) && recv(slot->fd, sink, sizeof sink, MSG_DONTWAIT) == 0) ||
		    (slot->revents & (POLLHUP | POLLERR)) ||
		    ((slot->revents & POLLOUT) && sub_flush(&sup->subs[i]) < 0))
			sub_close(sup, i);
	}
	if (sup->freeze_fd >= 0) {	/* the snapshot client is done, gone or took too long */
		struct pollfd *slot = &fds[freeze_slot];
		char sink[16];

		if ((slot->fd == sup->freeze_fd && ((slot->revents & (POLLHUP | POLLERR)) ||
		    ((slot->revents & POLLIN) && recv(slot->fd, sink, sizeof sink, MSG_DONTWAIT) <= 0))) ||
		    juno_now_ms() >= sup->freeze_until_ms)
			thaw_cell(sup);
	}
	if (fds[0].revents & POLLIN)
		accept_clients(sup, sup->listen_fd, 0);
	if (sup->blisten_fd >= 0 && (fds[bl_slot].revents & POLLIN))
		accept_clients(sup, sup->blisten_fd, 1);
	reap_handlers(sup);
	if (sup->spec->limit_set[JUNO_LIMIT_DISK] && (!sup->disk_check_ms || now - sup->disk_check_ms >= DISK_CHECK_MS))
		disk_check(sup);
}

/* The cell exited: record why and decide whether to restart. Returns 1 when the loop should end. */
static int handle_cell_exit(struct supervisor *sup, int wait_status)
{
	int shift;
	uint64_t delay_ms;
	int again;

	int pid = juno_cell_pid(sup->cell);
	char fields[96];

	check_oom(sup, true);
	thaw_cell(sup);
	sup->last_exit = exit_code(sup->cell, wait_status);
	juno_cell_free(sup->cell);
	sup->cell = NULL;

	again = !sup->stopping && !stop_requested &&
		(sup->spec->restart == JUNO_RESTART_ALWAYS ||
		 (sup->spec->restart == JUNO_RESTART_ON_FAILURE && sup->last_exit != 0)) &&
		sup->restarts < sup->spec->max_restarts;
	snprintf(fields, sizeof fields, "\"pid\":%d,\"status\":%d,\"restart\":%s", pid, sup->last_exit,
		again ? "true" : "false");
	emit_event(sup, "exited", fields, false);
	if (!again)
		return 1;

	/* exponential backoff, capped */
	shift = sup->restarts < RESTART_BACKOFF_MAX_SHIFT ? sup->restarts : RESTART_BACKOFF_MAX_SHIFT;
	delay_ms = (uint64_t)RESTART_BACKOFF_BASE_MS << shift;
	sup->restart_at_ms = juno_now_ms() + (delay_ms > RESTART_BACKOFF_CAP_MS ? RESTART_BACKOFF_CAP_MS : delay_ms);
	write_status(sup);
	return 0;
}

/* Restart the cell when its backoff has elapsed. Returns 1 when giving up. */
static int restart_cell(struct supervisor *sup)
{
	int rc;

	sup->restart_at_ms = 0;
	sup->restarts++;
	rc = juno_start(sup->spec, &sup->cell);
	if (rc) {
		sup->cell = NULL;
		/* 126/127 come from a payload that could not be executed, not from juno */
		sup->last_exit = rc > 0 ? rc : EXIT_START_FAILED;
		if (sup->restarts >= sup->spec->max_restarts)
			return 1;
		sup->restart_at_ms = juno_now_ms() + START_FAILED_RETRY_MS;
	} else {
		char fields[48];

		emit_started(sup);
		snprintf(fields, sizeof fields, "\"restarts\":%d", sup->restarts);
		emit_event(sup, "restarted", fields, false);
	}
	write_status(sup);
	return 0;
}

static void child_event(void *ud, const char *event, const char *child, int pid, int status)
{
	char fields[160];
	struct jbuf b = { 0 };

	jb_raw(&b, "\"name\":");
	jb_str(&b, child, strlen(child));
	if (!strcmp(event, "child_started"))
		snprintf(fields, sizeof fields, ",\"pid\":%d", pid);
	else
		snprintf(fields, sizeof fields, ",\"status\":%d", status);
	jb_raw(&b, fields);
	if (!b.err)
		emit_event(ud, event, b.p, false);
	jb_free(&b);
}

/* children appearing and ending; a child whose delegating cell has gone stops itself */
static void deleg_tick(struct supervisor *sup)
{
	uint64_t now = juno_now_ms();

	if (sup->spec->delegate && now - sup->deleg_ms >= DELEG_POLL_MS) {
		sup->deleg_ms = now;
		juno_deleg_poll(sup->name, &sup->watch, child_event, sup);
	}
	if (sup->spec->parent && !sup->stopping && now - sup->parent_ms >= PARENT_CHECK_MS) {
		sup->parent_ms = now;
		if (!juno_cell_running(sup->spec->parent)) {
			static const char note[] = "supervisor: the delegating cell is gone, stopping\n";

			log_write(sup, note, sizeof note - 1);
			begin_stop(sup, 1000);
		}
	}
}

/* Supervise until the cell is gone for good; returns the exit code. */
static int supervise(struct supervisor *sup)
{
	for (;;) {
		uint64_t now;
		int wait_status;

		if (stop_requested)
			begin_stop(sup, DEFAULT_STOP_GRACE_MS);
		now = juno_now_ms();
		check_state_dir(sup);
		poll_and_service(sup, now);
		check_oom(sup, false);
		deleg_tick(sup);

		if (sup->cell) {
			if (juno_cell_wait(sup->cell, &wait_status, 0) == 0) {
				if (handle_cell_exit(sup, wait_status))
					break;
			} else if (sup->stopping && juno_now_ms() >= sup->kill_at_ms) {
				juno_cell_kill(sup->cell, SIGKILL);
			}
		} else if (sup->stopping) {
			break;
		} else if (sup->restart_at_ms && juno_now_ms() >= sup->restart_at_ms) {
			if (restart_cell(sup))
				break;
		}
	}
	return sup->last_exit;
}

static void close_pair(int *pair)
{
	for (int i = 0; i < 2; i++) {
		if (pair[i] >= 0)
			close(pair[i]);
	}
}

/* Everything after supervision: stop helpers, flush output, record how it ended, remove the state. */
static void finish(struct supervisor *sup, int rc, int report_fd)
{
	thaw_cell(sup);
	if (sup->cell)
		juno_cell_free(sup->cell);
	drain_output(sup);
	for (int i = 0; i < sup->handler_count; i++) {	/* a follower finishes by itself once we are gone */
		if (sup->handler_kind[i] == CTL_EXEC || sup->handler_kind[i] == CTL_BROKER) {
			kill(sup->handlers[i], SIGKILL);
			waitpid(sup->handlers[i], NULL, 0);
		}
	}
	while (sup->client_count)
		client_close(sup, 0);
	if (sup->spec->delegate)
		juno_deleg_reap(sup->name, 3);
	juno_deleg_watch_free(&sup->watch);
	for (uint64_t end = juno_now_ms() + SUB_FLUSH_MS; sup->nsubs && juno_now_ms() < end; ) {
		struct pollfd fds[MAX_SUBS];
		int n = 0;

		for (int i = sup->nsubs - 1; i >= 0; i--) {
			if (sub_flush(&sup->subs[i]) < 0 || !sup->subs[i].qlen)
				continue;
			fds[n++] = (struct pollfd){ sup->subs[i].fd, POLLOUT, 0 };
		}
		if (!n)
			break;
		poll(fds, n, 20);
	}
	while (sup->nsubs)
		sub_close(sup, 0);

	close_pair(sup->tee_out);
	close_pair(sup->tee_err);
	close_pair(sup->log_pipe);
	if (sup->log_fd >= 0)
		close(sup->log_fd);
	if (sup->listen_fd >= 0)
		close(sup->listen_fd);
	if (sup->blisten_fd >= 0)
		close(sup->blisten_fd);
	if (report_fd >= 0)
		report_start(report_fd, rc < 0 ? rc : -EIO, "supervisor failed");

	if (sup->data_fd >= 0) {
		char text[160];
		int len = snprintf(text, sizeof text, "exit=%d\nrestarts=%d\nended=%ld\n",
				   rc < 0 ? EXIT_START_FAILED : rc, sup->restarts, (long)time(NULL));

		juno_put_file_at(sup->data_fd, "last", text, len);
	}
	juno_rm_tree(sup->runtime_dir);
	if (sup->lock_fd >= 0)
		close(sup->lock_fd);
	if (sup->runtime_fd >= 0)
		close(sup->runtime_fd);
	if (sup->data_fd >= 0)
		close(sup->data_fd);
	juno_spec_free(sup->spec);
}

/* The cell's spec against its policy before anything starts; rw sources become their resolved paths
 * so a restart cannot be redirected by a later symlink. A refusal goes to the log and stderr. */
static int policy_admit(struct supervisor *sup)
{
	char key[64], line[700];
	juno_spec *canon;
	int rc;

	if (!sup->spec->policy)
		return 0;
	canon = juno_spec_dup(sup->spec);
	if (!canon)
		return -ENOMEM;
	rc = juno_policy_verify(sup->spec, sup->name, canon, key, sizeof key);
	if (!rc) {
		juno_spec_free(sup->spec);
		sup->spec = canon;
		return 0;
	}
	juno_spec_free(canon);
	if (rc == -EKEYREJECTED) {
		int n = snprintf(line, sizeof line, "juno: %s\n", juno_error());

		log_write(sup, line, n < 0 ? 0 : (size_t)n >= sizeof line ? sizeof line - 1 : (size_t)n);
		fputs(line, stderr);
	}
	return rc;
}

static int serve(const juno_spec *spec, const char *name, int detach, int report_fd)
{
	struct supervisor sup = {
		.name = name, .listen_fd = -1, .lock_fd = -1, .runtime_fd = -1, .data_fd = -1, .log_fd = -1,
		.log_pipe = { -1, -1 }, .tee_out = { -1, -1 }, .tee_err = { -1, -1 }, .freeze_fd = -1, .blisten_fd = -1,
	};
	char err[600];
	int rc, plock = -1;

	juno_cell_name_hint = name;

	unsetenv(JUNO_BROKER_ENV);	/* host side: never a broker client */
	rc = open_state(&sup, report_fd);
	if (rc)
		return rc;

	sup.spec = juno_spec_dup(spec);
	if (!sup.spec) {
		report_start(report_fd, -ENOMEM, "spec copy failed");
		return -ENOMEM;
	}
	if (sup.spec->seccomp == JUNO_SECCOMP_LEARN)
		snprintf(sup.spec->learn_out, sizeof sup.spec->learn_out, "%s/seccomp-learned",
			 sup.data_dir);
	sup.spec->die_with_parent = true;
	sup.log_max = sup.spec->log_max ? sup.spec->log_max : LOG_DEFAULT_MAX;
	if (sup.spec->root_kind == JUNO_ROOT_OVERLAY && !sup.spec->root_path) {
		char upper[700];

		snprintf(upper, sizeof upper, "%s/upper", sup.data_dir);
		juno_spec_set_root(sup.spec, JUNO_ROOT_OVERLAY, upper);
	} else if (sup.spec->root_kind == JUNO_ROOT_IMAGE && !sup.spec->root_path) {
		char upper[700];

		snprintf(upper, sizeof upper, "%s/upper", sup.data_dir);
		sup.spec->root_path = strdup(upper);
	}
	for (int i = 0; i < sup.spec->nmounts; i++) {
		struct juno_mount *m = &sup.spec->mounts[i];
		char dir[700];

		if (m->kind != JUNO_MOUNT_COW || m->src)
			continue;
		snprintf(dir, sizeof dir, "%s/cow", sup.data_dir);
		mkdir(dir, 0755);
		snprintf(dir, sizeof dir, "%s/cow/%d", sup.data_dir, i);
		mkdir(dir, 0755);
		snprintf(dir, sizeof dir, "%s/cow/%d/upper", sup.data_dir, i);
		m->src = strdup(dir);
	}
	rc = juno_policy_inherit(&sup.spec->policy);
	if (!rc)
		rc = juno_policy_stamp(sup.spec);
	if (!rc)
		rc = juno_policy_lock(sup.spec, &plock);	/* held until the spec is registered */
	log_open(&sup);
	if (!rc)
		rc = policy_admit(&sup);
	if (rc) {
		snprintf(err, sizeof err, "%s", juno_error());
		report_start(report_fd, rc, err);
		goto done;
	}
	juno_spec_save_at(sup.spec, sup.data_fd, "spec");
	if (plock >= 0) {
		close(plock);
		plock = -1;
	}
	if (sup.log_fd < 0) {
		rc = -errno;
		snprintf(err, sizeof err, "open log: %s", strerror(errno));
		report_start(report_fd, rc, err);
		juno_seterr("%s", err);
		goto done;
	}

	rc = setup_output(&sup, detach, report_fd);
	if (rc)
		goto done;

	rc = bind_socket(&sup);
	if (rc) {
		snprintf(err, sizeof err, "control socket: %s", strerror(-rc));
		report_start(report_fd, rc, err);
		juno_seterr("%s", err);
		goto done;
	}
	if (sup.spec->delegate) {
		char bpath[700];

		juno_deleg_sweep(name);	/* leftovers of a supervisor that died */
		rc = bind_bsocket(&sup);
		if (!rc) {
			snprintf(bpath, sizeof bpath, "%s/bsock", sup.runtime_dir);
			rc = juno_deleg_prepare(sup.spec, bpath);
		}
		if (rc) {
			snprintf(err, sizeof err, "sub-broker: %s", strerror(-rc));
			report_start(report_fd, rc, err);
			juno_seterr("%s", err);
			goto done;
		}
	}
	install_signal_handlers();

	sup.started = time(NULL);
	rc = juno_start(sup.spec, &sup.cell);
	if (rc) {
		snprintf(err, sizeof err, "%s", juno_error());
		report_start(report_fd, rc, err);
		juno_seterr("%s", err);
		sup.cell = NULL;
		goto done;
	}
	write_status(&sup);
	if (sup.data_fd >= 0)	/* snapshot tells a cell that never ran from one that wrote nothing */
		juno_put_file_at(sup.data_fd, "started", "", 0);
	report_start(report_fd, 0, NULL);
	report_fd = -1;

	rc = supervise(&sup);
done:
	if (plock >= 0)
		close(plock);
	finish(&sup, rc, report_fd);
	return rc;	/* 126/127 mean the payload could not be executed, not that juno failed */
}

/* Run a named cell under a supervisor: in this process (foreground) or in a detached daemon whose
 * start result is passed back through a pipe. */
int juno_run_named(const juno_spec *spec, const char *name, int detach)
{
	char msg[512] = "supervisor exited before reporting";
	int report_pipe[2];
	int32_t rc = -EIO;
	pid_t child;

	if (!juno_valid_name(name)) {
		juno_seterr("invalid cell name '%s'", name ? name : "");
		return -EINVAL;
	}
	if (juno_broker_active())	/* inside a delegating cell: the host-side broker starts it */
		return juno_bc_start(spec, name, detach);
	if (!detach)
		return serve(spec, name, 0, -1);

	if (pipe(report_pipe) < 0)
		return -errno;
	fflush(NULL);
	child = fork();
	if (child < 0)
		return -errno;
	if (child == 0) {
		int serve_rc;

		close(report_pipe[0]);
		juno_deleg_drop_lock();
		setsid();
		if (fork() > 0)
			_exit(0);
		serve_rc = serve(spec, name, 1, report_pipe[1]);
		_exit(serve_rc < 0 ? 1 : 0);
	}

	close(report_pipe[1]);
	waitpid(child, NULL, 0);
	if (read(report_pipe[0], &rc, 4) == 4 && rc != 0) {	/* 126/127: the payload could not run */
		ssize_t got = read(report_pipe[0], msg, sizeof msg - 1);

		msg[got > 0 ? got : 0] = 0;
	}
	close(report_pipe[0]);
	if (rc)
		juno_seterr("%s", msg);
	return rc;
}
