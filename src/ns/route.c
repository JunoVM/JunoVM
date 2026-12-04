/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "ns.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <linux/sockios.h>
#include <unistd.h>

/* Named egress routes: the cell speaks plain HTTP to 127.0.0.1:3128/route/NAME/..., the proxy
 * (host side) re-originates the request over TLS and adds the configured headers, whose values
 * come from the host-side secret source for every request. TLS is done by `openssl s_client`
 * children that verify the peer against the host CA store, kept by the serving process in a
 * keep-alive pool per route: a handler leases one, frames request and response (Content-Length,
 * chunked) to know when the connection is clean again, and hands it back. Bytes pass through
 * unbuffered, so chunked bodies and event streams flow as they come. */

#define BUF_SIZE 16384
#define RESP_HEAD_MAX 16384
#define POOL_MAX 32
#define POOL_IDLE_PER_ROUTE 4

static char tls_helper[PATH_MAX];

static int is_ip_literal(const char *host)
{
	for (const char *p = host; *p; p++) {
		if ((*p < '0' || *p > '9') && *p != '.' && *p != ':')
			return 0;
	}
	return *host != 0;
}

/* first executable "openssl" in PATH */
static int find_helper(void)
{
	const char *path = getenv("PATH");
	char dir[PATH_MAX];

	if (!path)
		path = "/usr/local/bin:/usr/bin:/bin";
	while (*path) {
		size_t n = strcspn(path, ":");

		if (n && n < sizeof dir - 16) {
			memcpy(dir, path, n);
			snprintf(dir + n, sizeof dir - n, "/openssl");
			if (access(dir, X_OK) == 0) {
				snprintf(tls_helper, sizeof tls_helper, "%s", dir);
				return 0;
			}
		}
		path += n + (path[n] == ':');
	}
	return -ENOENT;
}

static const char *route_entry(const juno_spec *spec, const char *name, struct juno_route *r)
{
	for (int i = 0; i < spec->nroutes; i++) {
		if (!juno_route_split(spec->routes[i], r) && !strcmp(r->name, name))
			return spec->routes[i];
	}
	return NULL;
}

/* At start: fail closed when the TLS helper, a header's route or a secret is missing. */
int ns_route_prepare(const juno_spec *spec)
{
	if (find_helper()) {
		juno_seterr("egress-route needs the openssl command line tool in PATH for the upstream TLS leg");
		return -ENOENT;
	}
	for (int i = 0; i < spec->nrhdr; i++) {
		char route[ROUTE_NAME_MAX], hdr[ROUTE_HDR_MAX], secret[SECRET_NAME_MAX];
		struct juno_route r;
		int rc;

		if (juno_route_header_split(spec->route_hdrs[i], route, hdr, secret))
			return -EINVAL;
		if (!route_entry(spec, route, &r)) {
			juno_seterr("egress-route-header names the unknown route '%s'", route);
			return -EINVAL;
		}
		if (!spec->secret_source) {
			juno_seterr("egress-route-header needs secret-source");
			return -EINVAL;
		}
		rc = juno_secret_check(spec->secret_source, secret);
		if (rc) {
			if (rc != -EACCES)
				juno_seterr("egress-route: secret '%s' is not available (%s)", secret, strerror(-rc));
			return rc;
		}
	}
	return 0;
}

/* The TLS leg: stdin/stdout are one socket to us. Environment is cleared except the CA locations. */
static pid_t spawn_tls(const struct juno_route *r, int *fd)
{
	char target[ROUTE_HOST_MAX + 8], *envp[3] = { NULL, NULL, NULL };
	const char *ca = getenv("JUNO_TEST_ROUTE_CA");	/* tests only: extra trust anchor */
	char *argv[24];
	char env_file[PATH_MAX + 16], env_dir[PATH_MAX + 16];
	int pair[2], n = 0, e = 0;
	pid_t pid;

	snprintf(target, sizeof target, "%s:%d", r->host, r->port);
	argv[n++] = tls_helper;
	argv[n++] = "s_client";
	argv[n++] = "-quiet";
	argv[n++] = "-nocommands";
	argv[n++] = "-verify_quiet";
	argv[n++] = "-verify_return_error";
	argv[n++] = "-min_protocol";
	argv[n++] = "TLSv1.2";
	if (is_ip_literal(r->host)) {
		argv[n++] = "-verify_ip";
	} else {
		argv[n++] = "-servername";
		argv[n++] = (char *)r->host;
		argv[n++] = "-verify_hostname";
	}
	argv[n++] = (char *)r->host;
	if (ca) {
		argv[n++] = "-CAfile";
		argv[n++] = (char *)ca;
	}
	argv[n++] = "-connect";
	argv[n++] = target;
	argv[n] = NULL;
	if (getenv("SSL_CERT_FILE")) {
		snprintf(env_file, sizeof env_file, "SSL_CERT_FILE=%s", getenv("SSL_CERT_FILE"));
		envp[e++] = env_file;
	}
	if (getenv("SSL_CERT_DIR")) {
		snprintf(env_dir, sizeof env_dir, "SSL_CERT_DIR=%s", getenv("SSL_CERT_DIR"));
		envp[e++] = env_dir;
	}

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0)
		return -1;
	pid = fork();
	if (pid < 0) {
		close(pair[0]);
		close(pair[1]);
		return -1;
	}
	if (pid == 0) {
		dup2(pair[1], 0);
		dup2(pair[1], 1);
		syscall(SYS_close_range, 3U, ~0U, 0U);
		execve(tls_helper, argv, envp);
		_exit(127);
	}
	close(pair[1]);
	*fd = pair[0];
	return pid;
}

static int write_all(int fd, const char *buf, size_t len)
{
	for (size_t done = 0; done < len; ) {
		ssize_t sent = write(fd, buf + done, len - done);

		if (sent < 0 && errno == EINTR)
			continue;
		if (sent <= 0)
			return -1;
		done += sent;
	}
	return 0;
}

/* s_client exits silently, request unsent, when more than a few KiB are queued on its stdin at once.
 * Feed it small pieces and let each drain before the next. */
static int feed(int fd, const char *buf, size_t len)
{
	for (size_t done = 0; done < len; ) {
		size_t n = len - done < 2048 ? len - done : 2048;
		int queued = 0, spins = 0;

		if (write_all(fd, buf + done, n) < 0)
			return -1;
		done += n;
		while (ioctl(fd, SIOCOUTQ, &queued) == 0 && queued > 0) {
			if (++spins > 300000)
				return -1;
			usleep(100);
		}
	}
	return 0;
}

/* Header names that never pass: ours, hop-by-hop, and everything injected on this route. */
static int dropped(const juno_spec *spec, const char *route, const char *line, size_t len)
{
	static const char *const fixed[] = { "host", "connection", "proxy-connection", "keep-alive", "upgrade" };
	const char *colon = memchr(line, ':', len);
	size_t n;

	if (!colon)
		return 1;
	n = colon - line;
	for (size_t i = 0; i < sizeof fixed / sizeof *fixed; i++) {
		if (strlen(fixed[i]) == n && !strncasecmp(line, fixed[i], n))
			return 1;
	}
	for (int i = 0; i < spec->nrhdr; i++) {
		char r[ROUTE_NAME_MAX], hdr[ROUTE_HDR_MAX], secret[SECRET_NAME_MAX];

		if (!juno_route_header_split(spec->route_hdrs[i], r, hdr, secret) && !strcmp(r, route) &&
		    strlen(hdr) == n && !strncasecmp(line, hdr, n))
			return 1;
	}
	return 0;
}

static int hexval(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int bad_path(const char *path, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = path[i];

		if (c <= ' ' || c == 0x7f || c == '\\' || c == '#')
			return 1;
		if (c == '?')
			break;
		if (c == '.' && (i == 0 || path[i - 1] == '/') && path[i + 1] == '.' &&
		    (i + 2 >= len || path[i + 2] == '/' || path[i + 2] == '?'))
			return 1;
		/* an escape must not decode to a separator or control byte: no %2f, %5c, %0d, %2e ... */
		if (c == '%' && i + 2 < len) {
			int hi = hexval(path[i + 1]), lo = hexval(path[i + 2]);

			if (hi >= 0 && lo >= 0) {
				int v = hi * 16 + lo;

				if (v == '.' || v == '/' || v == '\\' || v < 0x20 || v == 0x7f)
					return 1;
			}
		}
	}
	return 0;
}

/* A request head is lines of CRLF: a bare CR or LF inside one would split the
 * rewritten request upstream (smuggling), so refuse the whole request. */
static int bad_ctl(const char *s, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c == '\r') {
			if (i + 1 >= n || s[i + 1] != '\n')
				return 1;
		} else if (c == '\n') {
			if (i == 0 || s[i - 1] != '\r')
				return 1;
		} else if ((c < 0x20 && c != '\t') || c == 0x7f)
			return 1;
	}
	return 0;
}

/* Rewrite the request head for the upstream. Returns a malloc'd buffer (secrets inside: zero it). */
static char *build_head(const juno_spec *spec, const struct juno_route *r, const char *head, size_t head_len,
	const char *method, size_t method_len, const char *path, size_t path_len, size_t *out_len)
{
	size_t cap = head_len + ROUTE_BASE_MAX + ROUTE_HOST_MAX + 128 +
		(size_t)spec->nrhdr * (ROUTE_HDR_MAX + SECRET_VALUE_MAX + 8);
	char *out = malloc(cap), *w;
	const char *line = memchr(head, '\n', head_len);
	int skipping = 0;

	if (!out)
		return NULL;
	w = out + snprintf(out, cap, "%.*s %s%s%.*s HTTP/1.1\r\n", (int)method_len, method, r->base,
			   *path == '?' ? "/" : "", (int)path_len, path);
	while (line && line + 1 < head + head_len) {
		const char *start = line + 1, *eol = memchr(start, '\n', head + head_len - start);
		size_t len;

		if (!eol)
			break;
		len = eol - start;
		if (len && start[len - 1] == '\r')
			len--;
		if (!len)
			break;
		if (*start == ' ' || *start == '\t') {
			if (!skipping) {
				memcpy(w, start, len);
				w += len;
				*w++ = '\r';
				*w++ = '\n';
			}
		} else {
			skipping = dropped(spec, r->name, start, len);
			if (!skipping) {
				memcpy(w, start, len);
				w += len;
				*w++ = '\r';
				*w++ = '\n';
			}
		}
		line = eol;
	}
	if (r->port == 443)
		w += sprintf(w, "Host: %s\r\n", r->host);
	else
		w += sprintf(w, "Host: %s:%d\r\n", r->host, r->port);
	*out_len = w - out;
	return out;
}

/* Append the injected headers; the values live in this buffer only until it is sent and zeroed. */
static int add_secrets(const juno_spec *spec, const struct juno_route *r, char *buf, size_t *len)
{
	char value[SECRET_VALUE_MAX + 1];

	for (int i = 0; i < spec->nrhdr; i++) {
		char route[ROUTE_NAME_MAX], hdr[ROUTE_HDR_MAX], secret[SECRET_NAME_MAX];
		int n;

		if (juno_route_header_split(spec->route_hdrs[i], route, hdr, secret) || strcmp(route, r->name))
			continue;
		n = juno_secret_read(spec->secret_source, secret, value, sizeof value);
		if (n < 0) {
			explicit_bzero(value, sizeof value);
			ns_proxy_log("proxy: route %s: secret '%s' unavailable\n", r->name, secret);
			return -1;
		}
		*len += sprintf(buf + *len, "%s: %s\r\n", hdr, value);
		explicit_bzero(value, sizeof value);
	}
	memcpy(buf + *len, "\r\n", 2);
	*len += 2;
	return 0;
}

/* --- HTTP/1.1 message framing ------------------------------------------------------------------- */

enum { BODY_NONE, BODY_LEN, BODY_CHUNKED, BODY_CLOSE };
enum { CH_SIZE, CH_EXT, CH_DATA, CH_CRLF, CH_TRAILER, CH_TRAILER_LINE };

struct body {
	int mode, cs, done, err;
	unsigned long long left;
};

static void body_init(struct body *b, int mode, unsigned long long len)
{
	memset(b, 0, sizeof *b);
	b->mode = mode;
	b->left = len;
	b->done = mode == BODY_NONE || (mode == BODY_LEN && !len);
}

/* bytes of p that belong to this body; stops at its end */
static size_t body_feed(struct body *b, const char *p, size_t n)
{
	size_t i = 0;

	if (b->mode == BODY_CLOSE)
		return n;
	while (i < n && !b->done && !b->err) {
		unsigned char c = p[i];

		if (b->mode == BODY_LEN || b->cs == CH_DATA) {
			size_t take = n - i < b->left ? n - i : (size_t)b->left;

			i += take;
			b->left -= take;
			if (!b->left) {
				if (b->mode == BODY_LEN)
					b->done = 1;
				else
					b->cs = CH_CRLF;
			}
			continue;
		}
		i++;
		switch (b->cs) {
		case CH_SIZE:
			if (hexval(c) >= 0) {
				if (b->left >> 40)
					b->err = 1;
				b->left = b->left * 16 + hexval(c);
				break;
			}
			if (c != '\n') {
				b->cs = CH_EXT;
				break;
			}
			/* fallthrough */
		case CH_EXT:
			if (c == '\n')
				b->cs = b->left ? CH_DATA : CH_TRAILER;
			break;
		case CH_CRLF:
			if (c == '\n')
				b->cs = CH_SIZE;
			else if (c != '\r')
				b->err = 1;
			break;
		case CH_TRAILER:
			if (c == '\n')
				b->done = 1;
			else if (c != '\r')
				b->cs = CH_TRAILER_LINE;
			break;
		case CH_TRAILER_LINE:
			if (c == '\n')
				b->cs = CH_TRAILER;
			break;
		}
	}
	return i;
}

/* number of header lines called name; the first one's trimmed value in v, vl */
static int header(const char *h, size_t len, const char *name, const char **v, size_t *vl)
{
	const char *line = memchr(h, '\n', len), *end = h + len;
	size_t nl = strlen(name);
	int count = 0;

	while (line && ++line < end) {
		const char *eol = memchr(line, '\n', end - line);
		const char *val, *ve;

		if (!eol)
			break;
		if ((size_t)(eol - line) > nl && line[nl] == ':' && !strncasecmp(line, name, nl)) {
			val = line + nl + 1;
			ve = eol;
			while (val < ve && (*val == ' ' || *val == '\t'))
				val++;
			while (ve > val && (ve[-1] == '\r' || ve[-1] == ' ' || ve[-1] == '\t'))
				ve--;
			if (!count++) {
				*v = val;
				*vl = ve - val;
			}
		}
		line = eol;
	}
	return count;
}

static int parse_len(const char *v, size_t n, unsigned long long *out)
{
	*out = 0;
	if (!n || n > 15)
		return -1;
	for (size_t i = 0; i < n; i++) {
		if (v[i] < '0' || v[i] > '9')
			return -1;
		*out = *out * 10 + (v[i] - '0');
	}
	return 0;
}

static int is_chunked(const char *v, size_t n)
{
	return n == 7 && !strncasecmp(v, "chunked", 7);
}

/* Request body framing from the client head. Ambiguous framing (both, twice, other codings) is refused. */
static int request_body(const char *h, size_t len, struct body *b)
{
	const char *v;
	size_t vl;
	unsigned long long cl = 0;
	int ncl = header(h, len, "content-length", &v, &vl), nte;

	if (ncl > 1 || (ncl && parse_len(v, vl, &cl)))
		return -1;
	nte = header(h, len, "transfer-encoding", &v, &vl);
	if (nte) {
		if (ncl || nte > 1 || !is_chunked(v, vl))
			return -1;
		body_init(b, BODY_CHUNKED, 0);
		return 0;
	}
	body_init(b, ncl ? BODY_LEN : BODY_NONE, cl);
	return 0;
}

struct resp {
	char h[RESP_HEAD_MAX];
	size_t hl;
	int head_req, code, keep, head_done, done, err;
	struct body b;
};

static int ci_has(const char *v, size_t n, const char *tok)
{
	size_t tl = strlen(tok);

	for (size_t i = 0; i + tl <= n; i++) {
		if (!strncasecmp(v + i, tok, tl))
			return 1;
	}
	return 0;
}

static void resp_head(struct resp *s)
{
	const char *v;
	size_t vl;
	unsigned long long cl = 0;
	int ncl;

	if (s->hl < 12 || strncmp(s->h, "HTTP/1.", 7) || s->h[8] != ' ') {
		s->err = 1;
		return;
	}
	s->code = atoi(s->h + 9);
	if (s->code >= 100 && s->code < 200 && s->code != 101) {
		s->hl = 0;	/* interim (100 Continue): the final head follows */
		return;
	}
	s->head_done = 1;
	s->keep = s->h[7] == '1' && s->code != 101 &&
		!(header(s->h, s->hl, "connection", &v, &vl) && ci_has(v, vl, "close"));
	ncl = header(s->h, s->hl, "content-length", &v, &vl);
	if (ncl == 1 && parse_len(v, vl, &cl))
		ncl = -1;
	if (s->head_req || s->code == 204 || s->code == 304 || s->code == 101)
		body_init(&s->b, BODY_NONE, 0);
	else if (header(s->h, s->hl, "transfer-encoding", &v, &vl))
		body_init(&s->b, is_chunked(v, vl) ? BODY_CHUNKED : BODY_CLOSE, 0);
	else if (ncl == 1)
		body_init(&s->b, BODY_LEN, cl);
	else
		body_init(&s->b, BODY_CLOSE, 0);
	if (s->b.mode == BODY_CLOSE)
		s->keep = 0;
	s->done = s->b.done;
}

/* bytes of p that belong to this response */
static size_t resp_feed(struct resp *s, const char *p, size_t n)
{
	size_t i = 0;

	while (i < n && !s->done && !s->err) {
		if (!s->head_done) {
			if (s->hl >= sizeof s->h) {
				/* a head we cannot frame: pass it on, end at close */
				s->head_done = 1;
				s->keep = 0;
				body_init(&s->b, BODY_CLOSE, 0);
				continue;
			}
			s->h[s->hl++] = p[i++];
			if (s->hl >= 4 && !memcmp(s->h + s->hl - 4, "\r\n\r\n", 4))
				resp_head(s);
			continue;
		}
		i += body_feed(&s->b, p + i, n - i);
		s->err = s->b.err;
		s->done = s->b.done;
	}
	return i;
}

/* --- upstream pool (serving process) ------------------------------------------------------------ */

struct pconn {
	int fd, owner;
	pid_t pid;
	long long since;
	char route[ROUTE_NAME_MAX];
};

static struct pconn pool[POOL_MAX];
static int npool;
static const juno_spec *pool_spec;

static long long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static int idle_limit_ms(void)
{
	const char *ie = getenv("JUNO_ROUTE_IDLE_MS");

	return ie && atoi(ie) > 0 ? atoi(ie) : 300000;
}

static void pool_drop(int i)
{
	close(pool[i].fd);
	if (pool[i].pid > 0) {
		kill(pool[i].pid, SIGKILL);
		waitpid(pool[i].pid, NULL, 0);
	}
	pool[i] = pool[--npool];
}

static int send_conn(int sock, int fd, char kind)
{
	char control[CMSG_SPACE(sizeof(int))] = { 0 };
	struct iovec iov = { &kind, 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);

	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof fd);
	return sendmsg(sock, &msg, MSG_NOSIGNAL) < 0 ? -1 : 0;
}

static int recv_conn(int sock, char *kind)
{
	char control[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { kind, 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
	struct cmsghdr *cmsg;
	int fd = -1;

	if (recvmsg(sock, &msg, MSG_CMSG_CLOEXEC) <= 0)
		return -1;
	cmsg = CMSG_FIRSTHDR(&msg);
	if (cmsg && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS)
		memcpy(&fd, CMSG_DATA(cmsg), sizeof fd);
	return fd;
}

void ns_route_pool_init(const juno_spec *spec)
{
	pool_spec = spec;
}

/* A handler's message: G/N NAME leases a pooled/new connection, P puts it back clean, D drops it.
 * -1 when the handler is gone (its lease is dropped). */
int ns_route_pool_ctl(int ctl)
{
	char msg[ROUTE_NAME_MAX + 2];
	ssize_t n = recv(ctl, msg, sizeof msg - 1, MSG_DONTWAIT);
	struct juno_route r;
	int i, idle = 0;

	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return 0;
	if (n > 0)
		msg[n] = 0;
	for (i = npool - 1; i >= 0; i--) {
		if (pool[i].owner != ctl)
			continue;
		if (n > 0 && msg[0] == 'P' && pool[i].pid > 0) {
			pool[i].owner = -1;
			pool[i].since = now_ms();
			snprintf(msg + 1, sizeof msg - 1, "%s", pool[i].route);
		} else {
			pool_drop(i);
		}
	}
	if (n <= 0)
		return -1;
	if (msg[0] == 'P') {
		/* keep a few idle per route; the oldest go */
		for (i = 0; i < npool; i++) {
			if (pool[i].owner < 0 && !strcmp(pool[i].route, msg + 1))
				idle++;
		}
		while (idle-- > POOL_IDLE_PER_ROUTE) {
			int old = -1;

			for (i = 0; i < npool; i++) {
				if (pool[i].owner < 0 && !strcmp(pool[i].route, msg + 1) &&
				    (old < 0 || pool[i].since < pool[old].since))
					old = i;
			}
			pool_drop(old);
		}
		return 0;
	}
	if ((msg[0] != 'G' && msg[0] != 'N') || !route_entry(pool_spec, msg + 1, &r))
		return send(ctl, "E", 1, MSG_NOSIGNAL) < 0 ? -1 : 0;
	if (msg[0] == 'G') {
		int best = -1;

		for (i = 0; i < npool; i++) {
			if (pool[i].owner < 0 && pool[i].pid > 0 && !strcmp(pool[i].route, r.name) &&
			    (best < 0 || pool[i].since > pool[best].since))
				best = i;
		}
		if (best >= 0) {
			pool[best].owner = ctl;
			return send_conn(ctl, pool[best].fd, 'R');
		}
	}
	if (npool == POOL_MAX) {
		for (i = 0; i < npool && pool[i].owner >= 0; i++)
			;
		if (i < npool)
			pool_drop(i);
	}
	if (npool < POOL_MAX) {
		struct pconn *c = &pool[npool];

		c->pid = spawn_tls(&r, &c->fd);
		if (c->pid > 0) {
			c->owner = ctl;
			snprintf(c->route, sizeof c->route, "%s", r.name);
			npool++;
			return send_conn(ctl, c->fd, 'F');
		}
	}
	return send(ctl, "E", 1, MSG_NOSIGNAL) < 0 ? -1 : 0;
}

/* idle connections: any event there is the upstream closing (or talking out of turn) */
int ns_route_pool_poll(struct pollfd *fds, int max)
{
	int n = 0;

	for (int i = 0; i < npool && n < max; i++) {
		if (pool[i].owner < 0) {
			fds[n].fd = pool[i].fd;
			fds[n].events = POLLIN;
			fds[n++].revents = 0;
		}
	}
	return n;
}

void ns_route_pool_events(const struct pollfd *fds, int n)
{
	long long now = now_ms();
	int limit = idle_limit_ms();

	for (int i = npool - 1; i >= 0; i--) {
		int gone;

		if (pool[i].owner >= 0)
			continue;
		gone = pool[i].pid <= 0 || now - pool[i].since >= limit;
		for (int k = 0; k < n && !gone; k++)
			gone = fds[k].fd == pool[i].fd && fds[k].revents;
		if (gone)
			pool_drop(i);
	}
}

/* ms until the next idle connection expires, -1 when none */
int ns_route_pool_timeout(void)
{
	long long now = now_ms(), next = -1;
	int limit = idle_limit_ms();

	for (int i = 0; i < npool; i++) {
		long long left = pool[i].since + limit - now;

		if (pool[i].owner < 0 && (next < 0 || left < next))
			next = left < 0 ? 0 : left;
	}
	return next > INT_MAX ? INT_MAX : (int)next;
}

int ns_route_pool_reaped(pid_t pid)
{
	for (int i = 0; i < npool; i++) {
		if (pool[i].pid == pid) {
			pool[i].pid = 0;
			return 1;
		}
	}
	return 0;
}

/* in a forked handler: the pool is the parent's */
void ns_route_pool_forget(void)
{
	for (int i = 0; i < npool; i++)
		close(pool[i].fd);
	npool = 0;
}

/* --- handler side ----------------------------------------------------------------------------- */

struct leg {
	int fd, ctl, reused;
	pid_t pid;
};

/* from the pool when there is one, else a private helper as before */
static int leg_open(struct leg *l, int ctl, const struct juno_route *r, int fresh)
{
	l->fd = -1;
	l->pid = 0;
	l->reused = 0;
	l->ctl = ctl;
	if (ctl >= 0) {
		char m[ROUTE_NAME_MAX + 2], kind = 0;
		int n = snprintf(m, sizeof m, "%c%s", fresh ? 'N' : 'G', r->name);

		if (send(ctl, m, n, MSG_NOSIGNAL) == n) {
			l->fd = recv_conn(ctl, &kind);
			if (l->fd >= 0) {
				l->reused = kind == 'R';
				return 0;
			}
		}
	}
	l->ctl = -1;
	l->pid = spawn_tls(r, &l->fd);
	return l->pid < 0 ? -1 : 0;
}

static void leg_close(struct leg *l, int keep)
{
	if (l->fd < 0)
		return;
	close(l->fd);
	l->fd = -1;
	if (l->ctl >= 0) {
		send(l->ctl, keep ? "P" : "D", 1, MSG_NOSIGNAL);
	} else if (l->pid > 0) {
		kill(l->pid, SIGKILL);
		waitpid(l->pid, NULL, 0);
	}
}

enum { RELAY_DONE, RELAY_RETRY, RELAY_FAIL };

/* One response; *keep when the connection ended clean on a message boundary. */
static int relay(int client, struct leg *l, struct body *rq, struct resp *rs, const char *name,
		 size_t *bytes_up, size_t *bytes_down, int *client_sent, int *keep)
{
	char buf[BUF_SIZE];
	int idle_ms = idle_limit_ms(), client_open = 1, ret = RELAY_FAIL;

	*keep = 0;
	while (!rs->done) {
		struct pollfd fds[2] = { { client_open && !rq->done ? client : -1, POLLIN, 0 }, { l->fd, POLLIN, 0 } };
		ssize_t got;
		size_t used;
		int pr = poll(fds, 2, idle_ms);

		if (pr == 0) {
			ns_proxy_log("proxy: route %s idle %d ms, closing\n", name, idle_ms);
			break;
		}
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			got = read(l->fd, buf, sizeof buf);
			if (got <= 0) {
				if (rs->head_done && rs->b.mode == BODY_CLOSE)
					rs->done = 1;
				else if (!*bytes_down && !rs->hl)
					ret = RELAY_RETRY;
				break;
			}
			used = resp_feed(rs, buf, got);
			if (rs->err || write_all(client, buf, used) < 0)
				break;
			*bytes_down += used;
			if (used < (size_t)got)
				rs->keep = 0;
		}
		if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			got = read(client, buf, sizeof buf);
			if (got <= 0) {
				client_open = 0;
				if (!rq->done)
					break;
				continue;
			}
			used = body_feed(rq, buf, got);
			if (rq->err || feed(l->fd, buf, used) < 0)
				break;
			*bytes_up += used;
			*client_sent = 1;
		}
	}
	explicit_bzero(buf, sizeof buf);
	if (rs->done) {
		ret = RELAY_DONE;
		*keep = rs->keep && rq->done;
	}
	return ret;
}

int ns_route_request(const juno_spec *spec, int client, int ctl, const char *head, size_t request_len, size_t head_len)
{
	const char *sp1 = memchr(head, ' ', request_len), *sp2, *target, *rest, *name_end;
	struct juno_route r;
	char name[ROUTE_NAME_MAX], logpath[161];
	char *up = NULL;
	size_t up_len, path_len, used, total, bytes_up = 0, bytes_down = 0;
	int client_sent = 0, keep = 0, res = RELAY_FAIL, code = 0;
	struct body rq;
	struct resp *rs;
	struct leg leg = { -1, -1, 0, 0 };

	if (!sp1 || strncmp(sp1 + 1, "/route/", 7))
		return 0;
	target = sp1 + 1;
	sp2 = memchr(target, ' ', head + request_len - target);
	if (!sp2 || sp1 == head || !spec->nroutes) {
		ns_proxy_reply(client, !spec->nroutes ? "404 Not Found" : "400 Bad Request");
		ns_proxy_log("proxy: route request refused (%s)\n", !spec->nroutes ? "no routes" : "malformed request line");
		return 1;
	}
	if (bad_ctl(head, request_len)) {
		ns_proxy_reply(client, "400 Bad Request");
		ns_proxy_log("proxy: route request refused (control character in the request head)\n");
		return 1;
	}
	for (const char *p = head; p < sp1; p++) {
		if (!((*p >= 'A' && *p <= 'Z') || *p == '-')) {
			ns_proxy_reply(client, "400 Bad Request");
			ns_proxy_log("proxy: route request refused (bad method)\n");
			return 1;
		}
	}
	rest = target + 7;
	name_end = rest;
	while (name_end < sp2 && *name_end != '/' && *name_end != '?')
		name_end++;
	if ((size_t)(name_end - rest) >= sizeof name)
		name_end = rest + sizeof name - 1;
	memcpy(name, rest, name_end - rest);
	name[name_end - rest] = 0;
	path_len = sp2 - name_end;
	snprintf(logpath, sizeof logpath, "%.*s", (int)strcspn(target, "? "), target);

	if (!route_entry(spec, name, &r)) {
		ns_proxy_reply(client, "404 Not Found");
		ns_proxy_log("proxy: route %.48s %.*s %s status=404 (unknown route)\n", name, (int)(sp1 - head), head, logpath);
		return 1;
	}
	if (bad_path(name_end, path_len)) {
		ns_proxy_reply(client, "400 Bad Request");
		ns_proxy_log("proxy: route %s %.*s %s status=400 (bad path)\n", r.name, (int)(sp1 - head), head, logpath);
		return 1;
	}
	if (request_body(head, request_len, &rq)) {
		ns_proxy_reply(client, "400 Bad Request");
		ns_proxy_log("proxy: route %s %.*s %s status=400 (ambiguous body framing)\n", r.name, (int)(sp1 - head), head,
			     logpath);
		return 1;
	}
	used = body_feed(&rq, head + request_len, head_len - request_len);
	rs = calloc(1, sizeof *rs);
	if (rs)
		up = build_head(spec, &r, head, request_len, head, sp1 - head, name_end, path_len, &up_len);
	if (up) {
		/* room for every injected header plus the client's bytes after the head */
		size_t need = up_len + (size_t)spec->nrhdr * (ROUTE_HDR_MAX + SECRET_VALUE_MAX + 4) + 4 + used;
		char *grown = realloc(up, need);

		if (!grown) {
			free(up);
			up = NULL;
		} else {
			up = grown;
		}
	}
	if (!up || rq.err || add_secrets(spec, &r, up, &up_len) < 0) {
		if (up) {
			explicit_bzero(up, up_len);
			free(up);
		}
		free(rs);
		ns_proxy_reply(client, "502 Bad Gateway");
		return 1;
	}
	memcpy(up + up_len, head + request_len, used);
	total = up_len + used;
	bytes_up = used;

	/* A pooled connection may have been closed upstream meanwhile: when nothing came back and the
	 * whole request is still in hand, send it once more on a new connection. */
	for (int attempt = 0; attempt < 2; attempt++) {
		memset(rs, 0, sizeof *rs);
		rs->head_req = sp1 - head == 4 && !memcmp(head, "HEAD", 4);
		if (leg_open(&leg, ctl, &r, attempt > 0)) {
			ns_proxy_log("proxy: route %s: cannot start the TLS helper\n", r.name);
			break;
		}
		res = feed(leg.fd, up, total) < 0 ? RELAY_RETRY :
			relay(client, &leg, &rq, rs, r.name, &bytes_up, &bytes_down, &client_sent, &keep);
		if (res == RELAY_RETRY && leg.reused && !client_sent && !bytes_down) {
			leg_close(&leg, 0);
			continue;
		}
		break;
	}
	explicit_bzero(up, total);
	free(up);
	if (res == RELAY_DONE)
		code = rs->code;
	leg_close(&leg, res == RELAY_DONE && keep);
	free(rs);
	if (!bytes_down)
		ns_proxy_reply(client, "502 Bad Gateway");
	if (code)
		ns_proxy_log("proxy: route %s %.*s %s status=%03d up=%zu down=%zu bytes%s\n", r.name, (int)(sp1 - head), head,
			     logpath, code, bytes_up, bytes_down, leg.reused ? " reused" : "");
	else
		ns_proxy_log("proxy: route %s %.*s %s status=502 up=%zu down=%zu bytes\n", r.name, (int)(sp1 - head), head,
			     logpath, bytes_up, bytes_down);
	return 1;
}
