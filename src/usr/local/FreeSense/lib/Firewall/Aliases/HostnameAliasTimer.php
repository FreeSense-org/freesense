<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;

/** Run under the configuration owner lock. Keep recurring timers out of durable configuration history. */
final class HostnameAliasTimer {
	public static function due(int $interval, array $sources, ?int &$next = null): bool {
		$state = new PrivateServiceState(getenv('FREESENSE_ALIAS_RESOLVER_DIR') ?: '/var/run/freesense-alias-resolver');
		$file = $state->directory.'/last-check';
		$authority = hash('sha256',json_encode($sources,JSON_THROW_ON_ERROR));
		$observed = is_file($file) ? file_get_contents($file,length: 128) : '';
		$now = time();
		if (preg_match('/\A([0-9a-f]{64}) ([0-9]{1,12})\z/', $observed,$last) && $last[1] === $authority
			&& (int)$last[2] <= $now && $now - (int)$last[2] < $interval) {
			$next = (int)$last[2] + $interval;
			return false;
		}
		$next = $now + $interval;
		PrivateFile::replace($file,"$authority $now");
		return true;
	}
}
