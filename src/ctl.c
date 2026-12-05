/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "internal.h"
#include "json.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define PATH_BUF 512
#define MAX_CTL_MESSAGE (1u << 20)
#define POLL_USEC 20000
#define CTL_MAX_FDS 4
#define MAX_REMOVE_DEPTH_START 64

/* Runtime (sockets, locks) and data (specs, logs) directories of a cell or area. */
int juno_dirs(const char *name, char *runtime_dir, char *data_dir, size_t len)
{
	const char *env;

	if ((env = getenv("JUNO_RUNTIME_DIR")) && *env)
		snprintf(runtime_dir, len, "%s/%s", env, name);
	else if ((env = getenv("XDG_RUNTIME_DIR")) && *env)
		snprintf(runtime_dir, len, "%s/juno/%s", env, name);
	else
		snprintf(runtime_dir, len, "/tmp/juno-%u/%s", getuid(), name);

	if ((env = getenv("JUNO_DATA_DIR")) && *env)
		snprintf(data_dir, len, "%s/%s", env, name);
	else if ((env = getenv("XDG_DATA_HOME")) && *env)
		snprintf(data_dir, len, "%s/juno/%s", env, name);
	else if ((env = getenv("HOME")) && *env)
		snprintf(data_dir, len, "%s/.local/share/juno/%s", env, name);
	else
		return -1;
	return 0;
}

/* Remove the non-directory entries of dir_fd (a symlink is unlinked, never followed); returns
 * the first subdirectory name found or NULL when only files were left. */
static char *remove_files_find_subdir(int dir_fd, int *err)
{
	DIR *dir;
	struct dirent *entry;
	char *subdir = NULL;
	int fd = dup(dir_fd);

	if (fd < 0 || !(dir = fdopendir(fd))) {
		*err = -errno;
		if (fd >= 0)
			close(fd);
		return NULL;
	}
	rewinddir(dir);
	while ((entry = readdir(dir))) {
		struct stat st;

		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		if (fstatat(dir_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			if (!subdir)
				subdir = strdup(entry->d_name);
		} else {
			unlinkat(dir_fd, entry->d_name, 0);
		}
	}
	closedir(dir);
	return subdir;
}

/* Iterative, fd-relative removal in a child of its own: no recursion and no path buffers, so a
 * payload cannot make the depth of its tree crash us, and no name is resolved through a symlink. */
static int remove_tree_iteratively(const char *path)
{
	struct stat st;
	struct { int fd; char *name; } *stack = NULL;
	size_t depth = 0, capacity = 0;
	int fd, rc = 0;

	if (lstat(path, &st) < 0)
		return errno == ENOENT ? 0 : -errno;
	if (!S_ISDIR(st.st_mode))
		return unlink(path) < 0 ? -errno : 0;

	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	fchmod(fd, 0700);

	for (;;) {
		int err = 0;
		char *subdir = remove_files_find_subdir(fd, &err);
		int sub;

		if (err) {
			rc = err;
			break;
		}
		if (subdir) {
			sub = openat(fd, subdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (sub < 0) {
				rc = -errno;
				free(subdir);
				break;
			}
			fchmod(sub, 0700);
			if (depth == capacity) {
				void *grown;

				capacity = capacity ? capacity * 2 : MAX_REMOVE_DEPTH_START;
				grown = realloc(stack, capacity * sizeof *stack);
				if (!grown) {
					rc = -ENOMEM;
					free(subdir);
					close(sub);
					break;
				}
				stack = grown;
			}
			stack[depth].fd = fd;
			stack[depth++].name = subdir;
			fd = sub;
			continue;
		}

		if (!depth)
			break;
		close(fd);
		depth--;
		fd = stack[depth].fd;
		err = unlinkat(fd, stack[depth].name, AT_REMOVEDIR);
		free(stack[depth].name);
		if (err < 0) {
			rc = -errno;
			break;
		}
	}
	while (depth--) {
		close(stack[depth].fd);
		free(stack[depth].name);
	}
	free(stack);
	close(fd);
	if (rc)
		return rc;
	return rmdir(path) < 0 ? -errno : 0;
}

int juno_rm_tree(const char *path)
{
	struct stat st;
	pid_t child;
	int status;

	if (lstat(path, &st) < 0)
		return -errno;
	fflush(NULL);
	child = fork();
	if (child < 0)
		return -errno;
	if (child == 0)
		_exit(remove_tree_iteratively(path) == 0 ? 0 : 1);
	waitpid(child, &status, 0);
	return lstat(path, &st) < 0 ? 0 : -EACCES;
}

/* A running supervisor holds a shared-lockable file lock on <runtime>/lock. */
static int lock_held(const char *runtime_dir)
{
	char path[700];
	int fd, held;

	snprintf(path, sizeof path, "%s/lock", runtime_dir);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	held = flock(fd, LOCK_SH | LOCK_NB) < 0 && errno == EWOULDBLOCK;
	close(fd);
	return held;
}

/* The value of "key=value" in a small state file; 0 when found. */
static int read_state_value(const char *path, const char *key, char *out, size_t len)
{
	FILE *fp = fopen(path, "re");
	char line[512];
	size_t key_len = strlen(key);
	int found = 0;

	if (!fp)
		return -1;
	while (fgets(line, sizeof line, fp)) {
		if (!strncmp(line, key, key_len) && line[key_len] == '=') {
			line[strcspn(line, "\n")] = 0;
			snprintf(out, len, "%s", line + key_len + 1);
			found = 1;
			break;
		}
	}
	fclose(fp);
	return found ? 0 : -1;
}

/* --- client side of the control socket --- */

int juno_ctl_connect(const char *name)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF];
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd;

	if (!juno_valid_name(name) || juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir) < 0) {
		juno_seterr("bad cell name '%s'", name ? name : "");
		return -EINVAL;
	}
	if (snprintf(addr.sun_path, sizeof addr.sun_path, "%s/sock", runtime_dir) >= (int)sizeof addr.sun_path) {
		juno_seterr("control socket path too long (%zu bytes, the limit is %zu): %.200s/sock",
			strlen(runtime_dir) + 5, sizeof addr.sun_path - 1, runtime_dir);
		return -ENAMETOOLONG;
	}

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
		int saved = errno;

		close(fd);
		juno_seterr("cell '%s' is not running (%s)", name, strerror(saved));
		return saved == ENOENT || saved == ECONNREFUSED ? -ESRCH : -saved;
	}
	return fd;
}

/* Read (or write, when sending) exactly len bytes. */
static int transfer(int fd, void *buf, size_t len, int sending)
{
	size_t done = 0;

	while (done < len) {
		ssize_t n = sending ? send(fd, (char *)buf + done, len - done, MSG_NOSIGNAL)
				    : read(fd, (char *)buf + done, len - done);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		done += n;
	}
	return 0;
}

/* --- error codes: errno names first, then the juno-specific ones --- */

static const struct { const char *code; int err; } error_codes[] = {
	{ "ENOENT", ENOENT }, { "EACCES", EACCES }, { "EPERM", EPERM }, { "EEXIST", EEXIST },
	{ "EINVAL", EINVAL }, { "ESRCH", ESRCH }, { "EBUSY", EBUSY }, { "ENOMEM", ENOMEM },
	{ "ENOSPC", ENOSPC }, { "EIO", EIO }, { "ENOTSUP", ENOTSUP }, { "ETIMEDOUT", ETIMEDOUT },
	{ "EPIPE", EPIPE }, { "EBADF", EBADF }, { "E2BIG", E2BIG }, { "ENOSYS", ENOSYS },
	{ "POLICY_DENIED", EKEYREJECTED }, { "QUOTA", EDQUOT }, { "NO_CGROUP", ENOTSUP },
	{ "BAD_FRAME", EBADMSG }, { "BAD_VERSION", EPROTONOSUPPORT }, { "NO_HELLO", EPROTO },
	{ "UNKNOWN_OP", ENOSYS }, { "TOO_BIG", EMSGSIZE }, { "NO_FDS", EBADF }, { "NOT_STOPPED", ENOTEMPTY },
};

const char *juno_err_code(int err)
{
	for (size_t i = 0; i < sizeof error_codes / sizeof *error_codes; i++) {
		if (error_codes[i].err == err)
			return error_codes[i].code;
	}
	return "EIO";
}

int juno_err_from_code(const char *code)
{
	for (size_t i = 0; i < sizeof error_codes / sizeof *error_codes; i++) {
		if (!strcmp(error_codes[i].code, code))
			return error_codes[i].err;
	}
	return EIO;
}

/* --- protocol v1 client: u32 length + JSON frames, fds optional alongside a frame --- */

/* A frame body of "length" bytes: range-checked and allocated (the caller NUL-terminates). */
static char *ctl_frame_alloc(uint32_t length, int *rc)
{
	char *text;

	if (length < 2 || length > MAX_CTL_MESSAGE) {
		*rc = -EPROTO;
		return NULL;
	}
	if (!(text = malloc(length + 1))) {
		*rc = -ENOMEM;
		return NULL;
	}
	*rc = 0;
	return text;
}

/* A whole frame (u32 length + body) from a buffer: the body, malloc'd and NUL-terminated. */
int ctl_parse_frame(const char *buf, size_t len, char **body, size_t *body_len)
{
	uint32_t length;
	char *text;
	int rc;

	if (len < 4)
		return -EPROTO;
	memcpy(&length, buf, 4);
	if (len - 4 != (size_t)length)
		return -EPROTO;
	text = ctl_frame_alloc(length, &rc);
	if (!text)
		return rc;
	memcpy(text, buf + 4, length);
	text[length] = 0;
	*body = text;
	if (body_len)
		*body_len = length;
	return 0;
}

/* One reply body as a parsed object under the protocol's limits. */
int ctl_decode_json(const char *text, size_t len, struct json **reply, char *errtext, size_t errlen)
{
	static const struct json_limits limits = { .depth = 6, .size = MAX_CTL_MESSAGE, .nodes = 4096 };

	return json_parse(text, len, &limits, reply, errtext, errlen);
}

/* One frame; a passed fd rides on its first bytes. Returns the NUL-terminated body. */
int ctl_read_frame(int fd, char **body, size_t *body_len, int *resp_fd)
{
	uint32_t length;
	char control[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { &length, 4 };
	struct msghdr msg = {
		.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control,
	};
	ssize_t got;
	char *text;
	int rc;

	do {
		got = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
	} while (got < 0 && errno == EINTR);
	if (got <= 0)
		return -EPIPE;
	if (resp_fd) {
		struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);

		*resp_fd = -1;
		if (cmsg && cmsg->cmsg_type == SCM_RIGHTS)
			memcpy(resp_fd, CMSG_DATA(cmsg), sizeof(int));
	}
	if ((size_t)got < 4 && transfer(fd, (char *)&length + got, 4 - got, 0))
		return -EPIPE;
	text = ctl_frame_alloc(length, &rc);
	if (!text)
		return rc;
	if (transfer(fd, text, length, 0)) {
		free(text);
		return -EPIPE;
	}
	text[length] = 0;
	*body = text;
	if (body_len)
		*body_len = length;
	return 0;
}

int ctl_send_frame(int fd, const char *text, size_t len, const int *fds, int nfds)
{
	uint32_t length = len;
	char *message = malloc(4 + len);
	char control[CMSG_SPACE(sizeof(int) * CTL_MAX_FDS)] = { 0 };
	struct iovec iov;
	struct msghdr msg = { .msg_iovlen = 1 };
	ssize_t sent;

	if (len > MAX_CTL_MESSAGE)
		return -EMSGSIZE;
	if (!message)
		return -ENOMEM;
	memcpy(message, &length, 4);
	memcpy(message + 4, text, len);
	iov = (struct iovec){ message, 4 + len };
	msg.msg_iov = &iov;
	if (nfds > 0) {
		struct cmsghdr *cmsg;

		msg.msg_control = control;
		msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
		memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * nfds);
	}
	sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
	if (sent > 0 && (size_t)sent < 4 + len && transfer(fd, message + sent, 4 + len - sent, 1))
		sent = -1;
	free(message);
	return sent < 0 ? -EPIPE : 0;
}

/* A reply's verdict: 0 for ok, else -errno with the message left in the error text. */
int ctl_reply_status(const struct json *reply)
{
	const struct json *err = json_get(reply, "err");
	const char *code, *msg;

	if (!err) {
		const struct json *ok = json_get(reply, "ok");

		return ok && ok->type == JSON_BOOL && ok->b ? 0 : -EPROTO;
	}
	code = json_get_str(err, "code");
	msg = json_get_str(err, "msg");
	if (msg && *msg)
		juno_seterr("%s", msg);
	return -juno_err_from_code(code ? code : "EIO");
}

/* Read one reply frame into a parsed object. */
int ctl_read_json(int fd, struct json **reply, int *resp_fd)
{
	char *text, errtext[96];
	size_t len;
	int rc = ctl_read_frame(fd, &text, &len, resp_fd);

	if (rc < 0)
		return rc;
	rc = ctl_decode_json(text, len, reply, errtext, sizeof errtext);
	free(text);
	if (rc < 0) {
		juno_seterr("bad reply from supervisor: %s", errtext);
		return -EPROTO;
	}
	return 0;
}

/* Inside a cell with a sub-broker (JUNO_BROKER) every call goes to that socket instead of a
 * supervisor, naming the child in the request; the host-side processes never see the variable. */
static const char *broker_path(void)
{
	const char *p = getenv(JUNO_BROKER_ENV);

	return p && *p ? p : NULL;
}

int juno_broker_active(void) { return broker_path() != NULL; }

static _Thread_local char broker_target[80];

static int broker_dial(const char *path, const char *name)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd;

	if (strlen(path) >= sizeof addr.sun_path || (name && strlen(name) >= sizeof broker_target)) {
		juno_seterr("bad broker socket or name");
		return -EINVAL;
	}
	memcpy(addr.sun_path, path, strlen(path) + 1);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
		int saved = errno;

		close(fd);
		juno_seterr("no sub-broker at %s (%s)", path, strerror(saved));
		return saved == ENOENT || saved == ECONNREFUSED ? -ESRCH : -saved;
	}
	snprintf(broker_target, sizeof broker_target, "%s", name ? name : "");
	return fd;
}

/* Connect and negotiate; the connection then carries one request. */
int ctl_v1_connect(const char *name)
{
	static const char hello[] = "{\"v\":1,\"caps\":[\"fd_passing\"]}";
	struct json *reply = NULL;
	long long version;
	const char *bp = broker_path();
	int fd = bp ? broker_dial(bp, name) : juno_ctl_connect(name), rc;

	if (fd < 0)
		return fd;
	if ((rc = ctl_send_frame(fd, hello, sizeof hello - 1, NULL, 0)) < 0 ||
	    (rc = ctl_read_json(fd, &reply, NULL)) < 0) {
		close(fd);
		return rc;
	}
	rc = ctl_reply_status(reply);
	if (!rc && (!json_get_int(reply, "v", &version) || version != 1)) {
		juno_seterr("supervisor speaks an unsupported protocol version");
		rc = -EPROTONOSUPPORT;
	}
	json_free(reply);
	if (rc < 0) {
		close(fd);
		return rc;
	}
	return fd;
}

/* Send {"id":1,"op":OP<extra>} (extra is a JSON member list starting with a comma, or NULL) and
 * read the reply. On success the parsed reply is in *out (when asked) and a passed fd in *resp_fd. */
int ctl_v1_request(int fd, const char *op, const char *extra, const int *fds, int nfds,
	struct json **out, int *resp_fd)
{
	struct jbuf b = { 0 };
	struct json *reply = NULL;
	int rc;

	jb_raw(&b, "{\"id\":1,\"op\":");
	jb_str(&b, op, strlen(op));
	if (broker_target[0]) {
		jb_raw(&b, ",\"name\":");
		jb_str(&b, broker_target, strlen(broker_target));
		broker_target[0] = 0;
	}
	if (extra)
		jb_raw(&b, extra);
	jb_raw(&b, "}");
	if (b.err) {
		jb_free(&b);
		return -ENOMEM;
	}
	rc = ctl_send_frame(fd, b.p, b.len, fds, nfds);
	jb_free(&b);
	if (rc < 0 || (rc = ctl_read_json(fd, &reply, resp_fd)) < 0)
		return rc;
	rc = ctl_reply_status(reply);
	if (out && !rc)
		*out = reply;
	else
		json_free(reply);
	return rc;
}

static int call_named(const char *name, const char *op, const char *extra, struct json **out)
{
	int fd = ctl_v1_connect(name), rc;

	if (fd < 0)
		return fd;
	rc = ctl_v1_request(fd, op, extra, NULL, 0, out, NULL);
	close(fd);
	return rc;
}

int ctl_lock_held(const char *runtime_dir) { return lock_held(runtime_dir); }
int ctl_state_value(const char *path, const char *key, char *out, size_t len) { return read_state_value(path, key, out, len); }

int juno_cell_running(const char *name)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF];

	return juno_valid_name(name) && juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir) == 0 &&
	       lock_held(runtime_dir);
}

/* Freeze the cell's cgroup; it stays frozen while *held (a connection to the supervisor) is open. */
int juno_freeze_hold(const char *name, int *held)
{
	struct json *reply = NULL;
	int sock = ctl_v1_connect(name), rc;

	if (sock < 0)
		return sock;
	rc = ctl_v1_request(sock, "freeze", NULL, NULL, 0, &reply, NULL);
	json_free(reply);
	if (rc < 0) {
		close(sock);
		return rc;
	}
	*held = sock;
	return 0;
}

/* --- remote cell handle --- */

static int remote_kill(juno_cell *cell, int sig)
{
	char extra[40];

	snprintf(extra, sizeof extra, ",\"sig\":%d", sig);
	return call_named(cell->name, "kill", extra, NULL);
}

static int last_exit_status(const char *name, int *status)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF], path[1100], value[64];

	juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir);
	snprintf(path, sizeof path, "%s/last", data_dir);
	if (read_state_value(path, "exit", value, sizeof value) < 0)
		return -1;
	*status = (atoi(value) & 0xff) << 8;
	return 0;
}

static int remote_wait(juno_cell *cell, int *status, int timeout_ms)
{
	uint64_t deadline = timeout_ms < 0 ? 0 : juno_now_ms() + timeout_ms;

	for (;;) {
		char runtime_dir[PATH_BUF], data_dir[PATH_BUF];

		if (broker_path()) {
			char text[1024];
			const char *e;

			if (juno_cell_status(cell->name, text, sizeof text) < 0 || strstr(text, "state=exited")) {
				e = strstr(text, "exit=");
				if (status)
					*status = ((e ? atoi(e + 5) : 0) & 0xff) << 8;
				cell->done = true;
				return 0;
			}
			if (deadline && juno_now_ms() >= deadline)
				return -ETIMEDOUT;
			usleep(POLL_USEC * 5);
			continue;
		}
		juno_dirs(cell->name, runtime_dir, data_dir, sizeof runtime_dir);
		if (!lock_held(runtime_dir)) {
			int exit_status = 0;

			last_exit_status(cell->name, &exit_status);
			if (status)
				*status = exit_status;
			cell->done = true;
			return 0;
		}
		if (deadline && juno_now_ms() >= deadline)
			return -ETIMEDOUT;
		usleep(POLL_USEC);
	}
}

/* argv and user as JSON members for an exec request */
static int exec_members(const juno_cell *cell, char *const argv[], struct jbuf *b)
{
	jb_raw(b, ",\"argv\":[");
	for (int i = 0; argv[i]; i++) {
		if (i)
			jb_raw(b, ",");
		jb_str(b, argv[i], strlen(argv[i]));
	}
	jb_raw(b, "]");
	if (cell->exec_user_set) {
		jb_raw(b, ",\"user\":{\"uid\":");
		jb_int(b, cell->exec_uid);
		jb_raw(b, ",\"gid\":");
		jb_int(b, cell->exec_gid);
		jb_raw(b, "}");
	}
	return b->err ? -ENOMEM : 0;
}

static int status_of(const struct json *reply)
{
	long long status = 0;

	json_get_int(reply, "status", &status);
	return (int)status;
}

static int remote_exec(juno_cell *cell, char *const argv[], int *status)
{
	int stdio_fds[3] = { 0, 1, 2 };
	struct jbuf b = { 0 };
	struct json *reply = NULL;
	int fd, rc;

	jb_raw(&b, ",\"fds\":{\"stdin\":0,\"stdout\":1,\"stderr\":2}");
	rc = exec_members(cell, argv, &b);
	if (rc < 0) {
		jb_free(&b);
		return rc;
	}
	if ((fd = ctl_v1_connect(cell->name)) < 0) {
		jb_free(&b);
		return fd;
	}
	rc = ctl_v1_request(fd, "exec", b.p, stdio_fds, 3, &reply, NULL);
	close(fd);
	jb_free(&b);
	if (rc < 0)
		return rc;
	if (status)
		*status = status_of(reply);
	json_free(reply);
	return 0;
}

/* tty mode: the first reply carries the pty master, the second the status */
static int remote_exec_tty(juno_cell *cell, char *const argv[], int *master, int *donefd)
{
	struct jbuf b = { 0 };
	struct json *reply = NULL;
	int fd, rc, master_fd = -1;

	if ((rc = exec_members(cell, argv, &b)) < 0) {
		jb_free(&b);
		return rc;
	}
	if ((fd = ctl_v1_connect(cell->name)) < 0) {
		jb_free(&b);
		return fd;
	}
	rc = ctl_v1_request(fd, "exec_tty", b.p, NULL, 0, &reply, &master_fd);
	jb_free(&b);
	json_free(reply);
	if (rc < 0 || master_fd < 0) {
		close(fd);
		return rc < 0 ? rc : -EIO;
	}
	*master = master_fd;
	*donefd = fd;
	return 0;
}

static int remote_exec_done(juno_cell *cell, int donefd, int *status)
{
	struct json *reply = NULL;
	int rc;

	(void)cell;
	rc = ctl_read_json(donefd, &reply, NULL);
	close(donefd);
	if (rc < 0)
		return rc;
	rc = ctl_reply_status(reply);
	if (!rc && status)
		*status = status_of(reply);
	json_free(reply);
	return rc;
}

static void remote_release(juno_cell *cell) { free(cell->name); }

const struct juno_backend juno_remote_backend = {
	.name = "remote", .kill = remote_kill, .wait = remote_wait, .exec = remote_exec,
	.exec_tty = remote_exec_tty, .exec_done = remote_exec_done, .release = remote_release,
};

int juno_cell_open(const char *name, juno_cell **out)
{
	struct json *status_reply = NULL;
	juno_cell *cell;
	int fd;

	if (broker_path()) {	/* the sub-broker answers for a child it knows, ENOENT for anything else */
		int rc = call_named(name, "status", NULL, &status_reply);

		if (rc < 0)
			return rc;
		json_free(status_reply);
		status_reply = NULL;
	} else {
		fd = juno_ctl_connect(name);
		if (fd < 0)
			return fd;
		close(fd);
	}

	cell = calloc(1, sizeof *cell);
	if (!cell)
		return -ENOMEM;
	cell->be = &juno_remote_backend;
	cell->pidfd = cell->ipidfd = -1;
	cell->name = strdup(name);

	if (call_named(name, "status", NULL, &status_reply) == 0) {
		long long pid = 0;

		json_get_int(status_reply, "pid", &pid);
		cell->pid = (int)pid;
		json_free(status_reply);
	}
	*out = cell;
	return 0;
}

int juno_cell_exec(juno_cell *cell, char *const argv[], int *status)
{
	if (!cell->be->exec) {
		juno_seterr("backend has no exec");
		return -ENOTSUP;
	}
	return cell->be->exec(cell, argv, status);
}

/* --- lifecycle helpers used by the CLI --- */

struct list_adapter { juno_list_fn fn; void *ud; };

static void list_adapt(const char *name, const char *state, int pid, long up, int restarts, const char *parent, void *ud)
{
	struct list_adapter *a = ud;

	(void)parent;
	a->fn(name, state, pid, up, restarts, a->ud);
}

int juno_list(juno_list_fn callback, void *userdata)
{
	struct list_adapter a = { callback, userdata };

	return juno_list_ex(list_adapt, &a);
}

/* the "parent" line of a saved spec */
int juno_cell_parent(const char *name, char *out, size_t len)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF], path[1100], line[600];
	FILE *fp;

	out[0] = 0;
	if (!juno_valid_name(name) || juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir) < 0)
		return -EINVAL;
	snprintf(path, sizeof path, "%s/spec", data_dir);
	if (!(fp = fopen(path, "re")))
		return -ENOENT;
	while (fgets(line, sizeof line, fp)) {
		if (!strncmp(line, "parent = ", 9)) {
			line[strcspn(line, "\n")] = 0;
			snprintf(out, len, "%s", line + 9);
			break;
		}
	}
	fclose(fp);
	return 0;
}

int juno_list_ex(juno_list_ex_fn callback, void *userdata)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF], base[PATH_BUF];
	DIR *dir;
	struct dirent *entry;

	if (broker_path())
		return juno_bc_list(callback, userdata);
	if (juno_dirs("x", runtime_dir, data_dir, sizeof runtime_dir) < 0)
		return -EINVAL;
	snprintf(base, sizeof base, "%s", runtime_dir);
	*strrchr(base, '/') = 0;

	dir = opendir(base);
	if (!dir)
		return 0;
	while ((entry = readdir(dir))) {
		char cell_dir[1100], file[1200], value[64];
		char state[32] = "starting", parent[80];
		int pid = 0, restarts = 0;
		long uptime = 0;

		if (entry->d_name[0] == '.' || !juno_valid_name(entry->d_name))
			continue;
		snprintf(cell_dir, sizeof cell_dir, "%s/%s", base, entry->d_name);
		snprintf(file, sizeof file, "%s/lock", cell_dir);
		if (access(file, F_OK) < 0)
			continue;	/* supervisor still creating it */
		if (!lock_held(cell_dir)) {
			juno_rm_tree(cell_dir);
			continue;
		}

		snprintf(file, sizeof file, "%s/status", cell_dir);
		if (read_state_value(file, "state", state, sizeof state) < 0)
			strcpy(state, "starting");
		if (read_state_value(file, "pid", value, sizeof value) == 0)
			pid = atoi(value);
		if (read_state_value(file, "restarts", value, sizeof value) == 0)
			restarts = atoi(value);
		if (read_state_value(file, "started", value, sizeof value) == 0)
			uptime = time(NULL) - atol(value);
		juno_cell_parent(entry->d_name, parent, sizeof parent);
		callback(entry->d_name, state, pid, uptime < 0 ? 0 : uptime, restarts, parent, userdata);
	}
	closedir(dir);
	return 0;
}

int juno_cell_status(const char *name, char *buf, size_t len)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF], path[1100];
	struct json *reply = NULL;
	size_t used;
	FILE *fp;
	int rc = call_named(name, "status", NULL, &reply);

	if (rc == 0) {
		const char *state = json_get_str(reply, "state");
		long long pid = 0, supervisor = 0, started = 0, restarts = 0, exit_code = 0;

		json_get_int(reply, "pid", &pid);
		json_get_int(reply, "supervisor", &supervisor);
		json_get_int(reply, "started", &started);
		json_get_int(reply, "restarts", &restarts);
		long long disk = 0;
		const struct json *part = json_get(reply, "disk_partial");

		json_get_int(reply, "exit", &exit_code);
		json_get_int(reply, "disk", &disk);
		snprintf(buf, len, "state=%s\npid=%lld\nsupervisor=%lld\nstarted=%lld\nrestarts=%lld\nexit=%lld\ndisk=%lld\n%s",
			state ? state : "unknown", pid, supervisor, started, restarts, exit_code, disk,
			part ? "disk_partial=true\n" : "");
		json_free(reply);
		return 0;
	}

	if (broker_path())
		return rc;
	/* not running: report how it ended */
	juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir);
	snprintf(path, sizeof path, "%s/last", data_dir);
	fp = fopen(path, "re");
	if (!fp)
		return -ENOENT;
	used = snprintf(buf, len, "state=exited\n");
	used += fread(buf + used, 1, len - used - 1, fp);
	buf[used] = 0;
	fclose(fp);
	return 0;
}

static int wait_gone(const char *name, int ms)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF];
	uint64_t deadline;

	juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir);
	deadline = juno_now_ms() + ms;
	while (lock_held(runtime_dir)) {
		if (juno_now_ms() >= deadline)
			return -ETIMEDOUT;
		usleep(POLL_USEC);
	}
	return 0;
}

/* a named cell with a data dir: it exists even when nothing runs */
static bool cell_known(const char *name)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF];
	struct stat st;

	return juno_valid_name(name) && juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir) >= 0 &&
	       stat(data_dir, &st) == 0 && S_ISDIR(st.st_mode);
}

int juno_cell_stop(const char *name, int grace_s)
{
	char extra[48];
	int rc;

	snprintf(extra, sizeof extra, ",\"grace_ms\":%u", grace_s * 1000u);
	rc = call_named(name, "stop", extra, NULL);
	if (rc == -ESRCH && !broker_path() && cell_known(name)) {	/* already stopped: nothing to do */
		juno_seterr("%s", "");
		return 0;
	}
	if (rc < 0 || broker_path())	/* the sub-broker waits itself */
		return rc;
	return wait_gone(name, grace_s * 1000 + 5000);
}

/* ask the supervisor to stop without waiting for it to finish */
int juno_cell_stop_nowait(const char *name, int grace_s)
{
	char extra[48];

	snprintf(extra, sizeof extra, ",\"grace_ms\":%u", grace_s * 1000u);
	return call_named(name, "stop", extra, NULL);
}

int juno_cell_signal(const char *name, int sig)
{
	char extra[40];

	snprintf(extra, sizeof extra, ",\"sig\":%d", sig);
	return call_named(name, "kill", extra, NULL);
}

static int copy_fd(int in_fd, int out_fd)
{
	char buf[8192];
	ssize_t got;

	while ((got = read(in_fd, buf, sizeof buf)) > 0) {
		if (write(out_fd, buf, got) < 0)
			return -errno;
	}
	return 0;
}

/* Stream the supervisor's live log to out_fd until it closes the connection. */
static int follow_log(const char *name, int out_fd, int follow)
{
	struct json *reply = NULL;
	int sock = ctl_v1_connect(name), rc;

	if (sock < 0)
		return sock;
	rc = ctl_v1_request(sock, "logs", follow ? ",\"follow\":true" : ",\"follow\":false", NULL, 0, &reply, NULL);
	json_free(reply);
	if (rc < 0) {
		close(sock);
		return rc;
	}

	for (;;) {
		uint32_t chunk_len;
		char buf[4096];

		if (transfer(sock, &chunk_len, 4, 0) || chunk_len == 0)
			break;
		while (chunk_len) {
			size_t n = chunk_len < sizeof buf ? chunk_len : sizeof buf;

			if (transfer(sock, buf, n, 0)) {
				close(sock);
				return 0;
			}
			if (write(out_fd, buf, n) < 0) {
				close(sock);
				return -errno;
			}
			chunk_len -= n;
		}
	}
	close(sock);
	return 0;
}

int juno_cell_logs(const char *name, int follow, int fd)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF], path[1100];
	int log_fd, rc;

	if (broker_path())
		return follow_log(name, fd, follow);
	if (!juno_valid_name(name) || juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir) < 0)
		return -EINVAL;
	if (follow && lock_held(runtime_dir))
		return follow_log(name, fd, 1);

	snprintf(path, sizeof path, "%s/log", data_dir);
	log_fd = open(path, O_RDONLY | O_CLOEXEC);
	if (log_fd < 0) {
		if (errno == ENOENT && cell_known(name))
			return 0;	/* a known cell that has written nothing: an empty log */
		juno_seterr("no log for '%s'", name);
		return -ENOENT;
	}
	rc = copy_fd(log_fd, fd);
	close(log_fd);
	return rc;
}

int juno_cell_events(const char *name, int log, int fd)
{
	struct json *reply = NULL;
	int sock = ctl_v1_connect(name), rc;

	if (sock < 0)
		return sock;
	rc = ctl_v1_request(sock, "subscribe", log ? ",\"log\":true" : NULL, NULL, 0, &reply, NULL);
	if (!rc) {	/* first line: where the cell stands now (not an event of the protocol) */
		const char *state = json_get_str(reply, "state");
		long long pid = 0, restarts = 0;
		char line[160];

		json_get_int(reply, "pid", &pid);
		json_get_int(reply, "restarts", &restarts);
		snprintf(line, sizeof line, "{\"event\":\"subscribed\",\"state\":\"%s\",\"pid\":%lld,\"restarts\":%lld}\n",
			state ? state : "unknown", pid, restarts);
		rc = write(fd, line, strlen(line)) < 0 ? -errno : 0;
	}
	json_free(reply);
	while (!rc) {
		char *text;
		size_t len;

		if (ctl_read_frame(sock, &text, &len, NULL) < 0)
			break;
		text[len] = '\n';	/* ctl_read_frame leaves room: the body is NUL-terminated */
		rc = write(fd, text, len + 1) < 0 ? -errno : 0;
		free(text);
	}
	close(sock);
	return rc;
}

int juno_cell_remove(const char *name, int force)
{
	char runtime_dir[PATH_BUF], data_dir[PATH_BUF], work[600];

	if (broker_path())
		return juno_bc_remove(name, force);
	if (!juno_valid_name(name) || juno_dirs(name, runtime_dir, data_dir, sizeof runtime_dir) < 0)
		return -EINVAL;
	if (juno_snapshot_busy(name))
		return -EBUSY;
	if (lock_held(runtime_dir)) {
		if (!force) {
			juno_seterr("cell '%s' is running (use -f)", name);
			return -EBUSY;
		}
		juno_cell_stop(name, 0);
		if (wait_gone(name, 3000))
			return -EBUSY;
	}
	juno_deleg_reap(name, 0);	/* children go with their parent */

	juno_rm_tree(runtime_dir);
	snprintf(work, sizeof work, "%s/upper.work", data_dir);
	juno_rmtree(work);
	if (access(data_dir, F_OK) < 0) {
		juno_seterr("no such cell '%s'", name);
		return -ENOENT;
	}
	return juno_rmtree(data_dir);
}

/* state files are created through a verified directory fd, never through a path that could be a planted symlink */
int juno_put_file_at(int dir_fd, const char *name, const char *data, size_t len)
{
	char temp[80];
	ssize_t written;
	int fd, err;

	snprintf(temp, sizeof temp, "%s.tmp", name);
	unlinkat(dir_fd, temp, 0);
	fd = openat(dir_fd, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;

	written = write(fd, data, len);
	err = written == (ssize_t)len ? 0 : EIO;
	if (close(fd) < 0 && !err)
		err = errno;
	if (!err && renameat(dir_fd, temp, dir_fd, name) < 0)
		err = errno;
	return -err;
}

/* Verify one path component is a real directory (no symlink) owned by us and closed to others. */
static int verify_state_dir(const char *path)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

	if (fd < 0 || fstat(fd, &st) < 0) {
		int saved = errno;

		if (fd >= 0)
			close(fd);
		juno_seterr("state directory %s is not a plain directory: %s", path, strerror(saved));
		return -saved;
	}
	close(fd);

	if (st.st_uid != geteuid() || (st.st_mode & 077)) {
		juno_seterr("state directory %s must be owned by uid %u with mode 0700 "
			"(it is uid %u, mode %04o); refusing to use it",
			path, geteuid(), st.st_uid, st.st_mode & 07777);
		return -EACCES;
	}
	return 0;
}

/* mkdir -p with mode 0700; the last nverify components must be real directories (no symlinks)
 * owned by us and closed to everyone else, whether we created them or found them */
int juno_mkdir_secure(const char *path, int nverify)
{
	char buf[1100];
	size_t len = strlen(path);
	int components = 0;
	int index = 0;

	if (len == 0 || len >= sizeof buf || path[0] != '/') {
		juno_seterr("state directory '%s' must be an absolute path", path);
		return -EINVAL;
	}
	memcpy(buf, path, len + 1);

	for (size_t i = 1; i < len; i++) {
		if (buf[i] == '/' && buf[i - 1] != '/')
			components++;
	}
	components++;

	for (size_t i = 1; i <= len; i++) {
		char saved_char;
		int rc;

		if (buf[i] != '/' && buf[i] != 0)
			continue;
		if (buf[i - 1] == '/')
			continue;

		saved_char = buf[i];
		buf[i] = 0;
		index++;
		if (mkdir(buf, 0700) < 0 && errno != EEXIST) {
			int saved = errno;

			juno_seterr("create %s: %s", buf, strerror(saved));
			return -saved;
		}
		if (index > components - nverify) {
			rc = verify_state_dir(buf);
			if (rc)
				return rc;
		}
		buf[i] = saved_char;
	}
	return 0;
}
