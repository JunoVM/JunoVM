/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "ns.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <net/if.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MOUNT_ATTR_RDONLY
#define MOUNT_ATTR_RDONLY 1
#endif
#ifndef MOUNT_ATTR_NODEV
#define MOUNT_ATTR_NODEV 4
#endif
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef OPEN_TREE_CLOEXEC
#define OPEN_TREE_CLOEXEC O_CLOEXEC
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x4
#endif
#ifndef MOVE_MOUNT_T_EMPTY_PATH
#define MOVE_MOUNT_T_EMPTY_PATH 0x40
#endif
#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif

#ifndef SYS_fsopen
#define SYS_fsopen 430
#endif
#ifndef SYS_fsconfig
#define SYS_fsconfig 431
#endif
#ifndef SYS_fsmount
#define SYS_fsmount 432
#endif
#ifndef FSCONFIG_SET_FLAG
#define FSCONFIG_SET_FLAG 0
#define FSCONFIG_SET_STRING 1
#define FSCONFIG_CMD_CREATE 6
#endif
#ifndef FSMOUNT_CLOEXEC
#define FSMOUNT_CLOEXEC 1
#endif
#ifndef MOUNT_ATTR_NOSUID
#define MOUNT_ATTR_NOSUID 0x2
#define MOUNT_ATTR_NODEV 0x4
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x4
#endif

#define NAME_MAX_COMPONENT 256
#define STAGE_PATH_MAX 4200

/* Step into one path component of dir_fd, creating it. Returns the new fd or -1 with errno set. */
static int open_component(int dir_fd, const char *name, int is_last, int is_file)
{
	int fd;

	if (is_last && is_file) {
		fd = openat(dir_fd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0 && errno == ENOENT) {
			int created = openat(dir_fd, name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);

			if (created >= 0) {
				close(created);
				fd = openat(dir_fd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
			}
		}
	} else {
		if (mkdirat(dir_fd, name, 0755) < 0 && errno != EEXIST)
			return -1;
		fd = openat(dir_fd, name, O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
	}
	return fd;
}

/* Open (creating) rel below root_fd one component at a time, refusing symlinks,
 * so a hostile rootfs cannot redirect a mount outside itself. */
int ns_open_in(int root_fd, const char *rel, int is_file)
{
	int cur = dup(root_fd);
	const char *pos = rel;

	if (cur < 0)
		return -1;
	for (;;) {
		char name[NAME_MAX_COMPONENT];
		const char *comp_end, *after;
		size_t comp_len;
		int fd, saved;

		while (*pos == '/')
			pos++;
		if (!*pos)
			break;

		comp_end = pos;
		while (*comp_end && *comp_end != '/')
			comp_end++;
		comp_len = comp_end - pos;
		if (comp_len >= sizeof name) {
			close(cur);
			errno = ENAMETOOLONG;
			return -1;
		}
		memcpy(name, pos, comp_len);
		name[comp_len] = 0;
		if (!strcmp(name, "..") || !strcmp(name, ".")) {
			close(cur);
			errno = EINVAL;
			return -1;
		}

		after = comp_end;
		while (*after == '/')
			after++;

		fd = open_component(cur, name, !*after, is_file);
		saved = errno;
		close(cur);
		if (fd < 0) {
			errno = saved;
			return -1;
		}
		cur = fd;
		pos = comp_end;
	}
	return cur;
}

static int mount_fd(const char *src, int target_fd, const char *type, unsigned long flags, const char *data)
{
	char path[64];

	ns_fmt(path, sizeof path, "/proc/self/fd/%d", target_fd);
	return mount(src, path, type, flags, data);
}

/* Bind src at rel: clone, set attrs on the detached tree, then move it onto the pinned
 * target, so no path is resolved again after the mount. Fresh filesystems take MS_RDONLY. */
static int ns_mount_at_attrs(int root_fd, const char *src, const char *rel, const char *type,
	unsigned long flags, const char *data, int is_file, int readonly, unsigned long long extra)
{
	int fd = ns_open_in(root_fd, rel, is_file);
	int rc, saved;

	if (fd < 0)
		return -1;
	if (flags & MS_BIND) {
		struct mount_attr attr = { .attr_set = extra | (readonly ? MOUNT_ATTR_RDONLY : 0) };
		int tree = syscall(SYS_open_tree, AT_FDCWD, src,
			OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | ((flags & MS_REC) ? AT_RECURSIVE : 0));

		rc = -1;
		if (tree >= 0) {
			rc = 0;
			if (attr.attr_set)
				rc = syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH | AT_RECURSIVE,
					&attr, sizeof attr);
			if (rc == 0)
				rc = syscall(SYS_move_mount, tree, "", fd, "",
					MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH);
			saved = errno;
			close(tree);
			errno = saved;
		}
	} else {
		rc = mount_fd(src, fd, type, readonly ? flags | MS_RDONLY : flags, data);
	}
	saved = errno;
	close(fd);
	errno = saved;
	return rc < 0 ? -1 : 0;
}

int ns_mount_at(int root_fd, const char *src, const char *rel, const char *type,
	unsigned long flags, const char *data, int is_file, int readonly)
{
	return ns_mount_at_attrs(root_fd, src, rel, type, flags, data, is_file, readonly, 0);
}

#define STEP(...) ns_die(ctx, __VA_ARGS__)

/* Create name in dir_fd with content; refuses to follow or overwrite anything. */
static int write_new_file(int dir_fd, const char *name, const char *content)
{
	int fd = openat(dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	size_t len = strlen(content);
	ssize_t written;

	if (fd < 0)
		return -1;
	written = write(fd, content, len);
	close(fd);
	return written == (ssize_t)len ? 0 : -1;
}

/* Only these host /etc entries are exposed, read-only, when they exist. */
static const char *const etc_binds[] = {
	"ld.so.cache", "ld.so.conf", "ld.so.conf.d", "alternatives", "ssl/certs",
	"ca-certificates", "localtime",
};

#define NAT_RESOLV "nameserver 10.0.2.3\n"

/* Recreate the usual top-level links, or bind the directories where the host has real ones. */
static void link_host_dirs(struct ns_ctx *ctx, int root_fd)
{
	static const char *const names[] = { "bin", "sbin", "lib", "lib32", "lib64", "libx32" };
	char host_path[64], target[512];
	struct stat st;

	for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
		ns_fmt(host_path, sizeof host_path, "/%s", names[i]);
		if (lstat(host_path, &st) < 0)
			continue;
		if (S_ISLNK(st.st_mode)) {
			ssize_t len = readlink(host_path, target, sizeof target - 1);

			if (len < 0)
				STEP("readlink %s", host_path);
			target[len] = 0;
			if (symlinkat(target, root_fd, names[i]) < 0)
				STEP("symlink %s", host_path);
		} else if (ns_mount_at(root_fd, host_path, host_path, NULL, MS_BIND | MS_REC, NULL, 0, 1) < 0) {
			STEP("bind-ro host %s", host_path);
		}
	}
}

/* Generated /etc files plus the read-only host entries. */
static void populate_etc(struct ns_ctx *ctx, int root_fd, int etc_fd)
{
	char hostname_line[300];
	struct stat st;

	if (write_new_file(etc_fd, "passwd", ctx->passwd) < 0 ||
	    write_new_file(etc_fd, "group", ctx->group) < 0 ||
	    write_new_file(etc_fd, "nsswitch.conf", "passwd: files\ngroup: files\nhosts: files dns\n") < 0 ||
	    write_new_file(etc_fd, "hosts", ctx->hosts) < 0)
		STEP("write generated /etc files");
	ns_fmt(hostname_line, sizeof hostname_line, "%s\n", ctx->hostname);
	if (write_new_file(etc_fd, "hostname", hostname_line) < 0)
		STEP("write /etc/hostname");

	for (size_t i = 0; i < sizeof etc_binds / sizeof *etc_binds; i++) {
		char src[96], dst[96];

		ns_fmt(src, sizeof src, "/etc/%s", etc_binds[i]);
		if (stat(src, &st) < 0)
			continue;
		ns_fmt(dst, sizeof dst, "/etc/%s", etc_binds[i]);
		if (ns_mount_at(root_fd, src, dst, NULL, MS_BIND | MS_REC, NULL, !S_ISDIR(st.st_mode), 1) < 0)
			STEP("bind-ro host %s", src);
	}

	if (ctx->spec->net == JUNO_NET_NAT) {
		int fd = openat(etc_fd, "resolv.conf", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);

		if (fd < 0 || write(fd, NAT_RESOLV, sizeof NAT_RESOLV - 1) != sizeof NAT_RESOLV - 1)
			STEP("write /etc/resolv.conf");
		close(fd);
	}
	if (ctx->spec->net == JUNO_NET_HOST && stat("/etc/resolv.conf", &st) == 0 &&
	    ns_mount_at(root_fd, "/etc/resolv.conf", "/etc/resolv.conf", NULL, MS_BIND, NULL, 1, 1) < 0)
		STEP("bind-ro host /etc/resolv.conf");
}

static void host_ro_root(struct ns_ctx *ctx)
{
	int root_fd, etc_fd;

	if (mount("tmpfs", ctx->stage, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755,size=4m") < 0)
		STEP("mount root tmpfs");
	root_fd = open(ctx->stage, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (root_fd < 0)
		STEP("open stage");

	if (ns_mount_at(root_fd, "/usr", "/usr", NULL, MS_BIND | MS_REC, NULL, 0, 1) < 0)
		STEP("bind-ro host /usr");
	link_host_dirs(ctx, root_fd);

	etc_fd = ns_open_in(root_fd, "/etc", 0);
	if (etc_fd < 0)
		STEP("create /etc");
	populate_etc(ctx, root_fd, etc_fd);
	close(etc_fd);
	close(root_fd);
}

/* overlay option strings use ',' and ':' as separators */
static void check_overlay_path(struct ns_ctx *ctx, const char *path, const char *what)
{
	if (strpbrk(path, ",:")) {
		errno = EINVAL;
		STEP("overlay %s %s", what, path);
	}
}

static int lookup_in(int root_fd, const char *rel, int *is_dir);

/* Open the path the policy check approved without following symlinks, and make sure the object
 * really sits there; the caller mounts from /proc/self/fd/N so the checked object is the mounted one. */
static int pin_open(struct ns_ctx *ctx, const char *path)
{
	char link[64], got[STAGE_PATH_MAX];
	int top = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC), is_dir, fd;
	ssize_t n;

	if (top < 0)
		STEP("open /");
	fd = lookup_in(top, path, &is_dir);
	close(top);
	if (fd < 0)
		STEP("pin %s", path);
	ns_fmt(link, sizeof link, "/proc/self/fd/%d", fd);
	n = readlink(link, got, sizeof got - 1);
	if (n < 0 || (size_t)n != strlen(path) || memcmp(got, path, n)) {
		errno = ESTALE;
		STEP("%s changed while the cell started", path);
	}
	return fd;
}

/* The kernel takes mount data of one page at most, which caps a layer list at about 70 layers.  The
 * mount API takes the layers one by one (lowerdir+, first layer on top), with no such limit.  The
 * result is moved to dfd/path (an empty path names dfd itself). */
static int overlay_fs_mount(const char *const *lowers, int nlowers, const char *upper, const char *work,
			    int userxattr, int dfd, const char *path, unsigned int flags)
{
	int fs = (int)syscall(SYS_fsopen, "overlay", FSMOUNT_CLOEXEC), mfd, rc = -1, saved;

	if (fs < 0)
		return -1;
	for (int i = 0; i < nlowers; i++)
		if (syscall(SYS_fsconfig, fs, FSCONFIG_SET_STRING, "lowerdir+", lowers[i], 0) < 0)
			goto out;
	if (syscall(SYS_fsconfig, fs, FSCONFIG_SET_STRING, "upperdir", upper, 0) < 0 ||
	    syscall(SYS_fsconfig, fs, FSCONFIG_SET_STRING, "workdir", work, 0) < 0)
		goto out;
	if (userxattr && syscall(SYS_fsconfig, fs, FSCONFIG_SET_FLAG, "userxattr", NULL, 0) < 0)
		goto out;
	if (syscall(SYS_fsconfig, fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0)
		goto out;
	mfd = (int)syscall(SYS_fsmount, fs, FSMOUNT_CLOEXEC, MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID);
	if (mfd < 0)
		goto out;
	rc = (int)syscall(SYS_move_mount, mfd, "", dfd, path, MOVE_MOUNT_F_EMPTY_PATH | flags);
	saved = errno;
	close(mfd);
	errno = saved;
out:
	saved = errno;
	close(fs);
	errno = saved;
	return rc;
}

/* the same, with the colon separated list the option strings use */
static int overlay_fs_mount_list(const char *lower, const char *upper, const char *work, int dfd,
				 const char *path, unsigned int flags)
{
	char *copy = strdup(lower);
	const char **v = NULL;
	int n = 0, rc = -1, saved;

	if (copy) {
		for (const char *p = lower; p; p = strchr(p, ':') ? strchr(p, ':') + 1 : NULL)
			n++;
		v = calloc(n + 1, sizeof *v);
	}
	if (v) {
		char *save = NULL;

		n = 0;
		for (char *t = strtok_r(copy, ":", &save); t; t = strtok_r(NULL, ":", &save))
			v[n++] = t;
		rc = overlay_fs_mount(v, n, upper, work, 0, dfd, path, flags);
		if (rc < 0)
			rc = overlay_fs_mount(v, n, upper, work, 1, dfd, path, flags);
	}
	saved = errno;
	free(v);
	free(copy);
	errno = saved;
	return rc;
}

static void overlay_root(struct ns_ctx *ctx)
{
	const juno_spec *spec = ctx->spec;
	char opts[4096], upper[64];
	int pin = -1;
	size_t len;

	if (!spec->nlayers) {
		errno = EINVAL;
		STEP("overlay: no lower layer given");
	}
	len = ns_fmt(opts, sizeof opts, "lowerdir=");
	for (int i = 0; i < spec->nlayers; i++) {
		check_overlay_path(ctx, spec->layers[i], "layer");
		if (len < sizeof opts)	/* ns_fmt returns the length it needed, which can pass the buffer */
			len += ns_fmt(opts + len, sizeof opts - len, "%s%s", i ? ":" : "", spec->layers[i]);
	}
	if (ctx->pin_root) {
		pin = pin_open(ctx, ctx->pin_root);
		ns_fmt(upper, sizeof upper, "/proc/self/fd/%d", pin);
	}
	if (strpbrk(spec->root_path, ",:") || strpbrk(ctx->workdir, ",:")) {
		errno = EINVAL;
		STEP("overlay upper %s", spec->root_path);
	}
	if (len < sizeof opts)
		len += ns_fmt(opts + len, sizeof opts - len, ",upperdir=%s,workdir=%s",
			      pin >= 0 ? upper : spec->root_path, ctx->workdir);
	if (len + 12 >= sizeof opts) {
		/* too long for one option string: configure the layers through the mount API */
		const char *up = pin >= 0 ? upper : spec->root_path;

		if (overlay_fs_mount((const char *const *)spec->layers, spec->nlayers, up, ctx->workdir, 0,
				     AT_FDCWD, ctx->stage, 0) < 0 &&
		    overlay_fs_mount((const char *const *)spec->layers, spec->nlayers, up, ctx->workdir, 1,
				     AT_FDCWD, ctx->stage, 0) < 0)
			STEP("mount overlay with %d layers (upper %s)", spec->nlayers, spec->root_path);
	} else if (mount("overlay", ctx->stage, "overlay", MS_NODEV | MS_NOSUID, opts) < 0) {
		/* unprivileged overlay needs user xattrs on some kernels */
		strcpy(opts + len, ",userxattr");
		if (mount("overlay", ctx->stage, "overlay", MS_NODEV | MS_NOSUID, opts) < 0)
			STEP("mount overlay (upper %s)", spec->root_path);
	}
	if (pin >= 0)
		close(pin);
}

int ns_net_up(void)
{
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int rc, saved;

	if (fd < 0)
		return -1;
	memset(&ifr, 0, sizeof ifr);
	strcpy(ifr.ifr_name, "lo");
	rc = ioctl(fd, SIOCGIFFLAGS, &ifr);
	if (rc == 0) {
		ifr.ifr_flags |= IFF_UP;
		rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
	}
	saved = errno;
	close(fd);
	errno = saved;
	return rc;
}

/* A nat cell on a dir/overlay root without its own resolv.conf gets a generated one. */
static void bind_generated_resolv(struct ns_ctx *ctx, int root_fd)
{
	char src[STAGE_PATH_MAX];
	int run_fd = ns_open_in(root_fd, "/run", 0);
	int file_fd = -1;

	/* a file on our own /run tmpfs is the bind source (memfd files cannot be bind mounted) */
	if (run_fd >= 0)
		file_fd = openat(run_fd, ".juno-resolv.conf",
				 O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (file_fd < 0 || write(file_fd, NAT_RESOLV, sizeof NAT_RESOLV - 1) != sizeof NAT_RESOLV - 1)
		STEP("write the generated resolv.conf");
	close(file_fd);
	close(run_fd);

	ns_fmt(src, sizeof src, "%s/run/.juno-resolv.conf", ctx->stage);
	if (ns_mount_at(root_fd, src, "/etc/resolv.conf", NULL, MS_BIND, NULL, 1, 1) < 0)
		STEP("bind /etc/resolv.conf");
}

/* DST shows lower through an overlay; upper (pinned when a policy checked it) takes the writes */
static void mount_cow(struct ns_ctx *ctx, int root_fd, const struct juno_mount *mnt, const char *pinned)
{
	char opts[4096 + 16], upper[64], lower[64], work[STAGE_PATH_MAX];
	int pin = -1, lpin = -1, rc;
	size_t len;

	if (strchr(mnt->lower, ',')) {
		errno = EINVAL;
		STEP("overlay lower %s", mnt->lower);
	}
	check_overlay_path(ctx, mnt->src, "upper");
	ns_fmt(work, sizeof work, "%s.work", mnt->src);
	if (pinned) {
		pin = pin_open(ctx, pinned);
		ns_fmt(upper, sizeof upper, "/proc/self/fd/%d", pin);
		/* the lower was checked with the upper: pin it too, the kernel would follow symlinks */
		if (strchr(mnt->lower, ':')) {
			errno = ENOTSUP;
			STEP("overlay %s: several layers cannot be pinned", mnt->dst);
		}
		lpin = pin_open(ctx, mnt->lower);
		ns_fmt(lower, sizeof lower, "/proc/self/fd/%d", lpin);
	}
	len = ns_fmt(opts, 4096, "lowerdir=%s,upperdir=%s,workdir=%s", pinned ? lower : mnt->lower,
		     pinned ? upper : mnt->src, work);
	if (len + 12 >= 4096) {
		/* too long for one option string: configure the layers through the mount API */
		int dfd = ns_open_in(root_fd, mnt->dst, 0);

		if (dfd < 0 || pinned) {
			errno = dfd < 0 ? errno : ENAMETOOLONG;
			STEP("bind-cow options for %s", mnt->dst);
		}
		rc = overlay_fs_mount_list(mnt->lower, mnt->src, work, dfd, "", MOVE_MOUNT_T_EMPTY_PATH);
		close(dfd);
		if (rc < 0)
			STEP("mount bind-cow %s -> %s", "layers", mnt->dst);
		return;
	}
	rc = ns_mount_at(root_fd, "overlay", mnt->dst, "overlay", MS_NODEV | MS_NOSUID, opts, 0, 0);
	if (rc < 0) {	/* unprivileged overlay needs user xattrs on some kernels */
		strcpy(opts + len, ",userxattr");
		rc = ns_mount_at(root_fd, "overlay", mnt->dst, "overlay", MS_NODEV | MS_NOSUID, opts, 0, 0);
	}
	if (rc < 0)
		STEP("mount bind-cow %s -> %s", mnt->lower, mnt->dst);
	if (pin >= 0)
		close(pin);
	if (lpin >= 0)
		close(lpin);
}

static void mount_user_mounts(struct ns_ctx *ctx, int root_fd)
{
	const juno_spec *spec = ctx->spec;

	for (int i = 0; i < spec->nmounts; i++) {
		const struct juno_mount *mnt = &spec->mounts[i];
		int readonly = !!(mnt->flags & JUNO_MNT_RO);
		char srcbuf[64];
		const char *src;
		int pin = -1;
		struct stat st;

		if (mnt->kind == JUNO_MOUNT_MASK)
			continue;
		if (mnt->kind == JUNO_MOUNT_COW) {
			mount_cow(ctx, root_fd, mnt, ctx->pin_mnt[i]);
			continue;
		}
		if (mnt->kind == JUNO_MOUNT_TMPFS) {
			if (ns_mount_at(root_fd, "tmpfs", mnt->dst, "tmpfs", MS_NOSUID | MS_NODEV,
					ctx->utmpopt, 0, readonly) < 0)
				STEP("mount tmpfs at %s", mnt->dst);
			continue;
		}
		src = mnt->src;
		if (ctx->pin_mnt[i]) {
			pin = pin_open(ctx, ctx->pin_mnt[i]);
			ns_fmt(srcbuf, sizeof srcbuf, "/proc/self/fd/%d", pin);
			src = srcbuf;
		}
		if (stat(src, &st) < 0)
			STEP("mount bind: source %s", mnt->src);
		if (ctx->spec->pristine_root && ctx->spec->root_kind != JUNO_ROOT_HOST_RO) {
			int is_dir = 0, fd = lookup_in(root_fd, mnt->dst, &is_dir);

			if (fd < 0)
				STEP("no %s in the root to bind %s on", mnt->dst, mnt->src);
			close(fd);
			if (is_dir != !!S_ISDIR(st.st_mode)) {
				errno = ENOTDIR;
				STEP("bind %s on %s: they are of different types", mnt->src, mnt->dst);
			}
		}
		if (ns_mount_at_attrs(root_fd, src, mnt->dst, NULL, MS_BIND | MS_REC, NULL,
				!S_ISDIR(st.st_mode), readonly, ctx->dev_ok[i] ? 0 : MOUNT_ATTR_NODEV) < 0)
			STEP("mount bind %s -> %s", mnt->src, mnt->dst);
		if (pin >= 0)
			close(pin);
	}
}

/* Existing path below root_fd, one component at a time without following symlinks (nothing is
 * created). Returns an O_PATH fd, -1 with errno; *is_dir tells the kind of the last component. */
static int lookup_in(int root_fd, const char *rel, int *is_dir)
{
	int cur = dup(root_fd);
	const char *pos = rel;

	if (cur < 0)
		return -1;
	for (;;) {
		char name[NAME_MAX_COMPONENT];
		struct stat st;
		size_t len;
		int fd;

		while (*pos == '/')
			pos++;
		if (!*pos)
			break;
		len = strcspn(pos, "/");
		if (len >= sizeof name || (len <= 2 && !strncmp(pos, "..", len)) || (len == 1 && *pos == '.')) {
			close(cur);
			errno = len >= sizeof name ? ENAMETOOLONG : EINVAL;
			return -1;
		}
		memcpy(name, pos, len);
		name[len] = 0;
		fd = openat(cur, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
		close(cur);
		if (fd < 0)
			return -1;
		if (fstat(fd, &st) < 0 || S_ISLNK(st.st_mode) || (pos[len] && !S_ISDIR(st.st_mode))) {
			close(fd);
			errno = S_ISLNK(st.st_mode) ? ELOOP : ENOTDIR;
			return -1;
		}
		*is_dir = S_ISDIR(st.st_mode);
		cur = fd;
		pos += len;
	}
	return cur;
}

#define MASK_FILE ".juno-mask"

/* Last of all mounts: a directory becomes an empty read-only tmpfs, anything else an empty
 * read-only file, so the hidden path looks absent. empty_fd is that file, on the cell's own /run. */
static void mount_masks(struct ns_ctx *ctx, int root_fd, int empty_fd)
{
	const juno_spec *spec = ctx->spec;
	char src[64];

	for (int i = 0; i < spec->nmounts; i++) {
		const struct juno_mount *mnt = &spec->mounts[i];
		int is_dir = 0, fd;

		if (mnt->kind != JUNO_MOUNT_MASK)
			continue;
		fd = lookup_in(root_fd, mnt->dst, &is_dir);
		if (fd < 0 && errno == ENOENT && (mnt->flags & JUNO_MNT_OPT))
			continue;
		if (fd < 0)
			STEP("mask %s", mnt->dst);
		close(fd);
		if (is_dir) {
			if (ns_mount_at(root_fd, "tmpfs", mnt->dst, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
					"mode=0555,size=4k,nr_inodes=2", 0, 1) < 0)
				STEP("mask directory %s", mnt->dst);
			continue;
		}
		ns_fmt(src, sizeof src, "/proc/self/fd/%d", empty_fd);
		if (ns_mount_at(root_fd, src, mnt->dst, NULL, MS_BIND, NULL, 1, 1) < 0)
			STEP("mask file %s", mnt->dst);
	}
}

/* Make the staged tree the root and detach the old one. */
static void pivot_into_stage(struct ns_ctx *ctx)
{
	int old_root_fd;

	if (chdir(ctx->stage) < 0)
		STEP("chdir new root");
	old_root_fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (syscall(SYS_pivot_root, ".", ".") < 0)
		STEP("pivot_root");
	ctx->pivoted = 1;

	/* the stage dir is no longer a mount point: remove it from the host before letting go of the old root */
	if (old_root_fd >= 0) {
		unlinkat(old_root_fd, ctx->stage + 1, AT_REMOVEDIR);
		close(old_root_fd);
	}
	if (umount2(".", MNT_DETACH) < 0)
		STEP("detach old root");
	if (chdir("/") < 0)
		STEP("chdir /");
}

/* The mountpoint of a standard filesystem, created when the rootfs allows it. A chroot-like
 * rootfs we may not write to has no mountpoint to give: 0 tells the caller to skip that mount
 * (chroot(1) mounts nothing either) instead of failing the start; anything else is left to
 * the mount itself, which reports it as it always did. */
static int mountpoint_ready(int root_fd, const char *rel, int is_file)
{
	int fd = ns_open_in(root_fd, rel, is_file);
	int saved;

	if (fd >= 0) {
		close(fd);
		return 1;
	}
	saved = errno;
	if (saved == EACCES || saved == EPERM || saved == EROFS)
		return 0;
	errno = saved;
	return 1;
}

/* pristine-root: only an existing directory is a mountpoint, nothing is created */
static int ready(int root_fd, const char *rel, int pristine)
{
	int is_dir = 0, fd;

	if (!pristine)
		return mountpoint_ready(root_fd, rel, 0);
	fd = lookup_in(root_fd, rel, &is_dir);
	if (fd < 0)
		return 0;
	close(fd);
	return is_dir;
}

int ns_build_root(struct ns_ctx *ctx)
{
	const juno_spec *spec = ctx->spec;
	int root_fd, run_fd = -1, empty_fd = -1;
	char srcbuf[64];
	int pristine = spec->pristine_root && spec->root_kind != JUNO_ROOT_HOST_RO;
	int proc = spec->proc_mode ? spec->proc_mode : spec->compat_pids ? JUNO_FS_HOST : JUNO_FS_FRESH;
	int sys = spec->sys_mode ? spec->sys_mode : spec->compat_pids ? JUNO_FS_HOST : JUNO_FS_NONE;
	int dev = spec->dev_mode ? spec->dev_mode : JUNO_FS_FRESH;

	switch (spec->root_kind) {
	case JUNO_ROOT_HOST_RO:
		host_ro_root(ctx);
		break;
	case JUNO_ROOT_DIR:
		if (ctx->pin_root) {
			int pin = pin_open(ctx, ctx->pin_root);

			ns_fmt(srcbuf, sizeof srcbuf, "/proc/self/fd/%d", pin);
			if (mount(srcbuf, ctx->stage, NULL, MS_BIND | MS_REC, NULL) < 0)
				STEP("bind root dir %s", spec->root_path);
			close(pin);
		} else if (mount(spec->root_path, ctx->stage, NULL, MS_BIND | MS_REC, NULL) < 0) {
			STEP("bind root dir %s", spec->root_path);
		}
		break;
	case JUNO_ROOT_OVERLAY:
		overlay_root(ctx);
		break;
	default:
		errno = EINVAL;
		STEP("root kind");
	}

	root_fd = open(ctx->stage, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (root_fd < 0)
		STEP("open new root");

	/* --compat: the host's own view, read-only. The pid namespace is shared, so the
	 * cell's user namespace does not own it and a fresh procfs could not be mounted
	 * here anyway; the binds create the mountpoints in a rootfs that allows it. */
	if (proc == JUNO_FS_HOST && ready(root_fd, "/proc", pristine) &&
	    ns_mount_at(root_fd, "/proc", "/proc", NULL, MS_BIND | MS_REC, NULL, 0, 1) < 0 && errno != ENOENT)
		STEP("bind the host /proc");
	if (sys == JUNO_FS_HOST && ready(root_fd, "/sys", pristine) &&
	    ns_mount_at(root_fd, "/sys", "/sys", NULL, MS_BIND | MS_REC, NULL, 0, 1) < 0 && errno != ENOENT)
		STEP("bind the host /sys");
	if (proc == JUNO_FS_FRESH && ready(root_fd, "/proc", pristine) &&
	    ns_mount_at(root_fd, "proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL, 0, 0) < 0)
		STEP("mount /proc");
	if (dev == JUNO_FS_FRESH && ready(root_fd, "/dev", pristine) && ns_mount_dev(root_fd, ctx->shmopt) < 0)
		STEP("setup /dev");
	if (dev == JUNO_FS_HOST && ready(root_fd, "/dev", pristine) &&
	    ns_mount_at(root_fd, "/dev", "/dev", NULL, MS_BIND | MS_REC, NULL, 0, 0) < 0)
		STEP("bind the host /dev");
	if (!pristine && mountpoint_ready(root_fd, "/tmp", 0) &&
	    ns_mount_at(root_fd, "tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, ctx->tmpopt, 0, 0) < 0)
		STEP("mount /tmp");
	if (!pristine && mountpoint_ready(root_fd, "/run", 0) &&
	    ns_mount_at(root_fd, "tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, ctx->runopt, 0, 0) < 0)
		STEP("mount /run");
	if (pristine) {
		ctx->no_init = 1;	/* nothing is bound into the root: the payload runs directly */
	} else if (spec->init == JUNO_INIT_TINY || spec->nesting) {
		if (!mountpoint_ready(root_fd, NS_INIT_IN_CELL, 1))
			ctx->no_init = 1;	/* nothing in the rootfs will hold the cell init:
						 * the payload runs directly, like --init none */
		else if (ns_mount_at(root_fd, ctx->initpath, NS_INIT_IN_CELL, NULL, MS_BIND, NULL, 1, 1) < 0)
			STEP("bind the cell init %s", ctx->initpath);
	}
	if (ctx->cg == 2 && mountpoint_ready(root_fd, "/sys/fs/cgroup", 0) &&
	    ns_mount_at(root_fd, "cgroup2", "/sys/fs/cgroup", "cgroup2",
			MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL, 0, 0) < 0)
		STEP("mount cgroup2 for the delegated subtree");

	if (spec->net == JUNO_NET_NAT && spec->root_kind != JUNO_ROOT_HOST_RO &&
	    faccessat(root_fd, "etc/resolv.conf", F_OK, AT_SYMLINK_NOFOLLOW) < 0)
		bind_generated_resolv(ctx, root_fd);

	if (ctx->policytxt) {	/* read-only binds onto themselves: neither can be unlinked or rewritten from inside */
		static const struct { const char *name, *path; } files[] = {
			{ ".juno-policy", JUNO_POLICY_IN_CELL }, { ".juno-cell", JUNO_CELL_MARK },
		};
		int fd = ns_open_in(root_fd, "/run", 0);

		for (int i = 0; i < 2; i++) {
			char self[STAGE_PATH_MAX];

			if (fd < 0 || write_new_file(fd, files[i].name, i ? "policy\n" : ctx->policytxt) < 0)
				STEP("write the inherited policy");
			ns_fmt(self, sizeof self, "%s/run/%s", ctx->stage, files[i].name);
			if (ns_mount_at(root_fd, self, files[i].path, NULL, MS_BIND, NULL, 1, 1) < 0)
				STEP("bind the inherited policy");
		}
		close(fd);
	}
	/* the empty file for file masks lives on the cell's /run tmpfs, opened before a user mount can cover it */
	for (int i = 0; i < spec->nmounts; i++) {
		if (spec->mounts[i].kind != JUNO_MOUNT_MASK)
			continue;
		run_fd = ns_open_in(root_fd, "/run", 0);
		empty_fd = run_fd < 0 ? -1 : openat(run_fd, MASK_FILE, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0444);
		/* without a /run to hold it the file is only needed by a mask whose target
		 * exists: mount_masks reports that one when it comes to it */
		if (empty_fd < 0 && run_fd >= 0)
			STEP("create the empty mask file");
		break;
	}
	mount_user_mounts(ctx, root_fd);
	if (empty_fd >= 0) {
		mount_masks(ctx, root_fd, empty_fd);
		unlinkat(run_fd, MASK_FILE, 0);
		close(empty_fd);
		close(run_fd);
	}
	close(root_fd);

	pivot_into_stage(ctx);
	return 0;
}
