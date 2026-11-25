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
#include <linux/sockios.h>
#include <unistd.h>

/* Named egress routes: the cell speaks plain HTTP to 127.0.0.1:3128/route/NAME/..., the proxy
 * (host side) re-originates the request over TLS and adds the configured headers, whose values
 * come from the host-side secret source when the upstream connection is opened. TLS is done by
 * an `openssl s_client` child that verifies the peer against the host CA store; the request and
 * response bytes pass through unbuffered, so chunked bodies and event streams flow as they come. */

#define BUF_SIZE 16384
#define STATUS_LEN 12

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
	w += sprintf(w, "Connection: close\r\n");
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

int ns_route_request(const juno_spec *spec, int client, const char *head, size_t request_len, size_t head_len)
{
	const char *sp1 = memchr(head, ' ', request_len), *sp2, *target, *rest, *name_end;
	struct juno_route r;
	char name[ROUTE_NAME_MAX], status[STATUS_LEN + 1] = "", logpath[161];
	char *up, buf[BUF_SIZE];
	size_t up_len, path_len, status_len = 0, bytes_up = 0, bytes_down = 0;
	int tls_fd = -1, open_side = 1, wrote;
	pid_t helper;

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

	helper = spawn_tls(&r, &tls_fd);
	if (helper < 0) {
		ns_proxy_reply(client, "502 Bad Gateway");
		ns_proxy_log("proxy: route %s: cannot start the TLS helper\n", r.name);
		return 1;
	}
	up = build_head(spec, &r, head, request_len, head, sp1 - head, name_end, path_len, &up_len);
	if (up) {
		/* room for every injected header plus the client's bytes after the head */
		size_t need = up_len + (size_t)spec->nrhdr * (ROUTE_HDR_MAX + SECRET_VALUE_MAX + 4) + 4 +
			(head_len - request_len);
		char *grown = realloc(up, need);

		if (!grown) {
			free(up);
			up = NULL;
		} else {
			up = grown;
		}
	}
	if (!up || add_secrets(spec, &r, up, &up_len) < 0) {
		if (up) {
			explicit_bzero(up, up_len);
			free(up);
		}
		kill(helper, SIGKILL);
		waitpid(helper, NULL, 0);
		close(tls_fd);
		ns_proxy_reply(client, "502 Bad Gateway");
		return 1;
	}
	memcpy(up + up_len, head + request_len, head_len - request_len);
	bytes_up = head_len - request_len;
	wrote = feed(tls_fd, up, up_len + (head_len - request_len));
	explicit_bzero(up, up_len + (head_len - request_len));
	free(up);

	int idle_ms = 300000;
	const char *ie = getenv("JUNO_ROUTE_IDLE_MS");
	if (ie && atoi(ie) > 0)
		idle_ms = atoi(ie);
	for (int client_open = 1; !wrote && open_side; ) {
		struct pollfd fds[2] = { { client_open ? client : -1, POLLIN, 0 }, { tls_fd, POLLIN, 0 } };
		ssize_t got;

		int pr = poll(fds, 2, idle_ms);
		if (pr == 0) {
			ns_proxy_log("proxy: route %s idle %d ms, closing\n", r.name, idle_ms);
			break;
		}
		if (pr < 0 && errno != EINTR)
			break;
		if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			got = read(tls_fd, buf, sizeof buf);
			if (got <= 0)
				break;
			for (ssize_t i = 0; i < got && status_len < STATUS_LEN; i++)
				status[status_len++] = buf[i];
			if (write_all(client, buf, got) < 0)
				break;
			bytes_down += got;
		}
		if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			got = read(client, buf, sizeof buf);
			if (got <= 0) {
				client_open = 0;
				shutdown(tls_fd, SHUT_WR);
			} else if (feed(tls_fd, buf, got) < 0) {
				break;
			} else {
				bytes_up += got;
			}
		}
	}
	explicit_bzero(buf, sizeof buf);
	close(tls_fd);
	kill(helper, SIGKILL);
	waitpid(helper, NULL, 0);
	if (!bytes_down)
		ns_proxy_reply(client, "502 Bad Gateway");
	ns_proxy_log("proxy: route %s %.*s %s status=%.3s up=%zu down=%zu bytes\n", r.name, (int)(sp1 - head), head,
		     logpath, status_len >= 12 ? status + 9 : "502", bytes_up, bytes_down);
	return 1;
}
