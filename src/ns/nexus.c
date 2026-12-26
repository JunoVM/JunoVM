/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "ns.h"
#include "nexus_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

/* ns = child: create a child of the cell's nexus namespace and move this team into it.
 * nexus drops a team with its last /dev/nexus fd, so the fd stays open across exec. */
void ns_nexus_join(struct ns_ctx *ctx)
{
	struct nexus_ns_create create = { 0 };
	struct nexus_ns_join join = { 0 };
	int fd;

	if (!ctx->spec->ns_child)
		return;
	fd = open("/dev/nexus", O_RDWR);
	if (fd < 0)
		ns_die(ctx, "ns = child: open /dev/nexus");
	if (ioctl(fd, NEXUS_NS_CREATE, &create) < 0)
		ns_die(ctx, "ns = child: create nexus namespace");
	if (create.ret) {
		errno = -create.ret;
		ns_die(ctx, create.ret == -EDQUOT ? "ns = child: nexus namespace quota reached" :
			    create.ret == -ELOOP ? "ns = child: nexus namespaces nested too deep" :
			    "ns = child: create nexus namespace");
	}
	join.id = create.id;
	join.key = create.key;
	if (ioctl(fd, NEXUS_NS_JOIN, &join) < 0)
		ns_die(ctx, "ns = child: join nexus namespace");
	if (join.ret) {
		errno = -join.ret;
		ns_die(ctx, "ns = child: join nexus namespace");
	}
	ns_keep(fd);
}
