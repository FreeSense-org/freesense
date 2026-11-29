<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

/* Operator menu numbers match the Development console. The command line accepts the original local commands too. */
final class ConsoleDashboard {
	public const array OPTIONS = [
		'Logout', 'Assign interfaces', 'Set interface IP address', 'WebUI and pairing',
		'Factory reset', 'Reboot', 'Power off', 'Ping host', 'Maintenance shell',
		'Packet filter states', 'Filter logs', 'Restart WebUI', 'Administration tools',
		'Update system', 'Manage SSH', 'Restore configuration', 'Restart PHP-FPM', 'Fleet management',
		'Administrator password',
	];

	public function home(array $snapshot, int $width, int $height, int $page = 0, array $available = []): string {
		$width = min(160, max(28, $width));
		$twoColumns = $width >= 66;
		$bar = str_repeat('-', $width - 1);
		$title = 'FreeSense  /  Appliance overview';
		// The state after the host name matters more than a long host name: shorten the name, never cut the state.
		$state = '   ' . $snapshot['firmware'] . '   Up ' . $snapshot['uptime'] . '   Config ' . $snapshot['configuration']
			. (($snapshot['administrator'] ?? null) === 'set' ? '   Admin password set' : '');
		$host = (string)$snapshot['hostname'];
		$room = max(8, $width - 1 - strlen($state));
		if (strlen($host) > $room) {
			$host = substr($host, 0, $room - 3) . '...';
		}
		$lines = [$title, $bar, $host . $state, 'Gateway   ' . (implode('   ', $snapshot['gateways']) ?: 'No default route')];
		if (($snapshot['firewall'] ?? null) !== null) {
			$lines[] = 'Firewall  ' . $snapshot['firewall'];
		}
		if ($snapshot['fleet'] !== null) {
			$lines[] = $snapshot['fleet'];
		}
		$lines[] = '';
		$lines[] = sprintf('%-7s %-11s %-12s %s', 'Role', 'Interface', 'Link', 'Address');
		$limit = max(1, min(6, $height - count($lines) - ($twoColumns ? 16 : 13)));
		$shown = array_slice($snapshot['interfaces'], 0, $limit);
		foreach ($shown as $device) {
			$lines[] = sprintf('%-7.7s %-11.11s %-12.12s %s', $device['role'], $device['device'],
				$device['link'], implode('  ', $device['addresses']) ?: 'Unassigned');
		}
		if (!$shown) {
			$lines[] = 'No external interface detected.';
		} elseif (count($shown) < count($snapshot['interfaces'])) {
			$lines[] = 'More interfaces available in Network details (N).';
		}
		$lines[] = $bar;
		$labels = self::OPTIONS;
		foreach ($available as $number => $enabled) {
			if (!$enabled && isset($labels[$number])) {
				$labels[$number] .= ' *';
			}
		}
		$notice = match ($snapshot['administrator'] ?? 'set') {
			'set' => '', 'disabled' => '   ! Reset administrator: 18', 'unknown' => '   ! Administrator unknown',
			default => '   ! Set administrator password: 18',
		};
		$lines[] = (in_array(false, $available, true) ? 'Actions    * Unavailable on this appliance' : 'Actions') . $notice;
		if ($twoColumns) {
			for ($i = 0; $i < 9; $i++) {
				$lines[] = sprintf('%2d  %-26s  %2d  %s', $i, $labels[$i], $i + 9, $labels[$i + 9]);
			}
			$lines[] = sprintf('%2d  %s', 18, $labels[18]);
		} else {
			$start = ($page % 4) * 6;
			for ($i = $start; $i < min($start + 6, count($labels)); $i++) {
				$lines[] = sprintf('%2d  %s', $i, $labels[$i]);
			}
			$lines[] = 'M  Next menu page';
		}
		$lines[] = 'N  Network details   B  Boot history   R  Refresh' . (($snapshot['twoFactor'] ?? false) ? '   T  2FA off' : '');
		$lines = array_map(static fn(string $line): string => substr(self::plain($line), 0, $width - 1), $lines);
		$lines[0] = "\033[1;36m" . $lines[0] . "\033[0m";
		return "\033[H\033[2J" . implode("\n", $lines) . "\n\nfreesense> ";
	}

	public function network(array $snapshot): string {
		$lines = ['Gateway  ' . (implode('   ', $snapshot['gateways']) ?: 'No default route')];
		foreach ($snapshot['interfaces'] as $item) {
			$lines[] = sprintf('%s  %s  %s  MTU %s  MAC %s', $item['role'], $item['device'], $item['link'], $item['mtu'], $item['mac']);
			$lines[] = '    ' . (implode('  ', $item['addresses']) ?: 'No address assigned');
		}
		return self::plain(implode("\n", $lines));
	}

	public static function plain(string $text): string {
		return preg_replace('/[^\x20-\x7e\n]/', '?', $text) ?? '';
	}
}
