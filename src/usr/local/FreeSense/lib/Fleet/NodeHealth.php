<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SystemStatus;
use RuntimeException;

/** Sample outside the callback lock. Publish only bounded metrics belonging to the current enrollment. */
final class NodeHealth {
	private const array GATEWAY_STATES = ['online','degraded','down','pending','disabled','unavailable'];
	private const string RUN = '/var/run/freesense-fleet-health';

	public static function collect(ConfigurationStore $store): void {
		$doc = $store->document();
		$membership = MonitorAccess::membership($doc);
		if ($membership === null) return;
		$at = time();
		$native = new SystemInfo();
		try { $uptime = $native->uptime()['seconds']; }
		catch (RuntimeException) { $uptime = null; }
		try { $resources = (new SystemStatus(facts:$native))->resources(); }
		catch (RuntimeException) { $resources = []; }
		$memory = $resources['memory'] ?? null;
		$total = disk_total_space('/');
		$free = disk_free_space('/');
		$sample = [
			'at'=>$at, 'node'=>$membership['public']['node'], 'uptime'=>$uptime, 'load'=>$resources['load'][0] ?? null,
			'memory'=>($memory['total_bytes'] ?? 0) > 0 ? (int)round(100 * $memory['used_bytes'] / $memory['total_bytes']) : null,
			'disk'=>$total > 0 && $free !== false && $free <= $total ? (int)round(100 * (1 - $free / $total)) : null
		];
		try {
			$readings = (new GatewayMonitor($store))->status($doc);
			$sample['gateways'] = self::gatewayCounts($readings['gateways']);
		} catch (RuntimeException|\DomainException|\InvalidArgumentException) {
			$sample['gateways'] = null;
		}
		try {
			$sample['carp'] = (new CarpStatus())->observedBindings($doc);
		} catch (RuntimeException|\DomainException|\InvalidArgumentException) {
			$sample['carp'] = null;
		}
		new PrivateServiceState(self::RUN);
		PrivateFile::replace(self::RUN.'/sample.json', json_encode($sample, JSON_THROW_ON_ERROR));
	}

	/** Report gateway states as counted by the System monitor, without exposing routing addresses or names. */
	public static function gatewayCounts(array $rows): array {
		$counts = array_fill_keys(self::GATEWAY_STATES, 0);
		foreach ($rows as $gateway) {
			$state = $gateway['state'] ?? 'unavailable';
			$counts[array_key_exists($state, $counts) ? $state : 'unavailable']++;
		}
		return $counts;
	}

	public static function read(string $id): ?array {
		if (PrivateServiceState::absent(self::RUN)) return null;
		PrivateServiceState::requireDirectory(self::RUN);
		$bytes = PrivateFile::read(self::RUN.'/sample.json', 8192);
		if ($bytes === null) return null;
		$data = json_decode($bytes, true, 4, JSON_THROW_ON_ERROR);
		return is_array($data) && ($data['node'] ?? null) === $id ? self::sample($data,time()) : null;
	}

	public static function sample(array $row, int $now): ?array {
		$at = $row['at'] ?? null;
		if (!is_int($at) || $at < $now - 600 || $at > $now + 60) return null;
		$load = $row['load'] ?? null;
		$result = ['at'=>$at, 'load'=>(is_int($load) || is_float($load)) && is_finite((float)$load) && $load >= 0 && $load <= 100000 ? $load : null];
		foreach (['uptime'=>PHP_INT_MAX, 'memory'=>100, 'disk'=>100] as $key=>$max) {
			$value = $row[$key] ?? null;
			$result[$key] = is_int($value) && $value >= 0 && $value <= $max ? $value : null;
		}
		$counts = $row['gateways'] ?? null;
		if (is_object($counts)) $counts = get_object_vars($counts);
		$result['gateways'] = is_array($counts) && count($counts) === count(self::GATEWAY_STATES)
			&& array_all(self::GATEWAY_STATES, static fn(string $state): bool => is_int($counts[$state] ?? null)
				&& $counts[$state] >= 0 && $counts[$state] <= 65535) ? $counts : null;
		$result['carp'] = self::carpBindings($row['carp'] ?? null);
		return $result;
	}

	/** Validate the authenticated transport shape before storing or displaying address and VHID observations. */
	public static function carpBindings(mixed $value): ?array {
		if (is_object($value)) $value = get_object_vars($value);
		if (!is_array($value) || count($value) > VirtualIps::MAX) return null;
		foreach ($value as $key => $role) {
			if (!is_string($key) || !preg_match('/\A([1-9][0-9]{0,2})@([a-f0-9:.]{2,45})\z/', $key, $parts)
				|| (int)$parts[1] > 255 || filter_var($parts[2], FILTER_VALIDATE_IP) === false
				|| inet_ntop(inet_pton($parts[2])) !== $parts[2]
				|| !in_array($role, ['MASTER','BACKUP','INIT','disabled','missing','unavailable'], true)) return null;
		}
		ksort($value);
		return $value;
	}
}
