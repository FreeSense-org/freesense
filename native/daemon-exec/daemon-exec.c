/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Keep only the three explicitly mapped standard streams before entering a long-lived service:
 *   freesense-daemon-exec /absolute/executable [argument ...]
 */
#include <sys/types.h>

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define REFUSED	71

static void
refuse(void)
{
	static const char message[] = "Cannot isolate descriptors for the native service.\n";

	(void)!write(STDERR_FILENO, message, sizeof(message) - 1);
	_exit(REFUSED);
}

int
main(int argc, char *argv[])
{
	int fd;

	if (argc < 2 || argv[1][0] != '/')
		refuse();
	for (fd = 0; fd <= 2; fd++)
		if (fcntl(fd, F_GETFD) == -1)
			refuse();
	closefrom(3);
	/* argv[0] of the service is the executable itself. */
	execv(argv[1], &argv[1]);
	refuse();
	return REFUSED;
}
