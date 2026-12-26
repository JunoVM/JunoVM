/* Copyright 2026, Dario Casalinuovo. All rights reserved. */
/* test helper: "info" prints the team's nexus ns_id, parent_ns and depth; "fd N" checks fd N is open */
#include "../src/ns/nexus_abi.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "fd"))
		return fcntl(atoi(argv[2]), F_GETFD) < 0;
	if (argc == 2 && !strcmp(argv[1], "info")) {
		struct nexus_ns_team_info2 ti = { .id = 0 };
		int fd = open("/dev/nexus", O_RDWR | O_CLOEXEC);

		if (fd < 0 || ioctl(fd, NEXUS_NS_TEAM_INFO2, &ti) < 0 || ti.ret) {
			perror("team info");
			return 1;
		}
		printf("%u %u %u\n", ti.ns_id, ti.parent_ns, ti.depth);
		return 0;
	}
	return 2;
}
