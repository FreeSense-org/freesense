#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run as root in an existing amd64 FreeBSD test guest with epair already loaded.
set -eu
test "$(uname -sm)" = 'FreeBSD amd64'
test "$(id -u)" = 0
test "$(/usr/local/bin/php -r 'echo PHP_VERSION;')" = 8.6.0
command -v jail >/dev/null
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d /tmp/fs-membership.XXXXXXXX)
name="fs_members_$(openssl rand -hex 4)"
jail -f /dev/null -c name="$name" host.hostname="$name" path=/ persist vnet
trap 'jail -r "$name"; find "$work" -depth -delete' EXIT
# All four unaddressed links are created inside the private VNET.
first=$(jexec "$name" ifconfig epair create)
second="${first%a}b"
foreign=$(jexec "$name" ifconfig epair create)
jexec "$name" /usr/local/bin/php "$root/tests/lab/interface-group-kernel.php" "$work" "$first" "$second" "$foreign"
