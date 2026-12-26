/* Copyright 2026, Dario Casalinuovo. All rights reserved. */

/* The nexus namespace ioctls (NEXUS_MAGIC 55-58), as laid out in the kernel's nexus.h. */
#ifndef JUNO_NEXUS_ABI_H
#define JUNO_NEXUS_ABI_H

#include <stdint.h>
#include <sys/ioctl.h>

#define NEXUS_MAGIC 'n'

struct nexus_ns_create {
	uint32_t	id;
	uint32_t	parent;
	uint64_t	key;
	int32_t		ret;
	uint32_t	flags;
};

struct nexus_ns_join {
	uint32_t	id;
	uint64_t	key;
	int32_t		ret;
};

struct nexus_ns_team_info2 {
	int32_t		id;
	uint32_t	uid;
	uint32_t	gid;
	uint32_t	ns_id;
	int32_t		elevated;
	uint32_t	parent_ns;
	uint32_t	depth;
	int32_t		ret;
};

#define NEXUS_NS_CREATE		_IOWR(NEXUS_MAGIC, 55, struct nexus_ns_create)
#define NEXUS_NS_JOIN		_IOW (NEXUS_MAGIC, 56, struct nexus_ns_join)
#define NEXUS_NS_TEAM_INFO2	_IOWR(NEXUS_MAGIC, 58, struct nexus_ns_team_info2)

#endif
