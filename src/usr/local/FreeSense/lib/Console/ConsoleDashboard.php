<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use FreeSense\Tui\TextWidth;

/* Operator menu numbers match the Development console. The command line accepts the original local commands too. */
final class ConsoleDashboard {
	public const array OPTIONS = [
		'Logout', 'Assign interfaces', 'Set interface IP address', 'WebUI and pairing',
		'Factory reset', 'Reboot', 'Power off', 'Ping host', 'Maintenance shell',
		'Packet filter states', 'Filter logs', 'Restart WebUI', 'Administration tools',
		'Update system', 'Manage SSH', 'Restore configuration', 'Restart PHP-FPM', 'Fleet management',
		'Administrator password',
	];

	public function __construct(private readonly ConsoleText $text = new ConsoleText()) {}

	/** The name of a menu action in the console's language. */
	public function label(int $number): string {
		return $this->text->t(self::OPTIONS[$number]);
	}

	public function home(array $snapshot, int $width, int $height, int $page = 0, array $available = []): string {
		$t = $this->text;
		$width = min(160, max(28, $width));
		$twoColumns = $width >= 66;
		$bar = str_repeat('-', $width - 1);
		$title = $t->t('FreeSense  /  Appliance overview');
		// The state after the host name matters more than a long host name: shorten the name, never cut the state.
		$state = '   ' . $snapshot['firmware'] . '   ' . $t->t('Up:') . ' ' . $snapshot['uptime'] . '   ' . $t->t('Config') . ' ' . $snapshot['configuration']
			. (($snapshot['administrator'] ?? null) === 'set' ? '   ' . $t->t('Admin password set') : '');
		$host = $t->display((string)$snapshot['hostname']);
		$room = max(8, $width - 1 - TextWidth::width($state));
		if (TextWidth::width($host) > $room) {
			$host = TextWidth::clip($host, $room - 3) . '...';
		}
		$lines = [$title, $bar, $host . $state, TextWidth::pad($t->t('Gateway') . '  ', 10) . (implode('   ', $snapshot['gateways']) ?: $t->t('No default route'))];
		if (($snapshot['firewall'] ?? null) !== null) {
			$lines[] = TextWidth::pad($t->t('Firewall') . '  ', 10) . $snapshot['firewall'];
		}
		if ($snapshot['fleet'] !== null) {
			$lines[] = $snapshot['fleet'];
		}
		$lines[] = '';
		$lines[] = self::column($t->t('Role'), 8) . self::column($t->t('Interface'), 12) . self::column($t->t('Link'), 13) . $t->t('Address');
		$limit = max(1, min(6, $height - count($lines) - ($twoColumns ? 16 : 13)));
		$shown = array_slice($snapshot['interfaces'], 0, $limit);
		foreach ($shown as $device) {
			$lines[] = self::column((string)$device['role'], 7) . ' ' . self::column((string)$device['device'], 11) . ' ' . self::column($t->t((string)$device['link']), 12) . ' '
				. (implode('  ', $device['addresses']) ?: $t->t('Unassigned'));
		}
		if (!$shown) {
			$lines[] = $t->t('No external interface detected.');
		} elseif (count($shown) < count($snapshot['interfaces'])) {
			$lines[] = $t->t('More interfaces available in Network details (N).');
		}
		$lines[] = $bar;
		$labels = array_map($t->t(...), self::OPTIONS);
		foreach ($available as $number => $enabled) {
			if (!$enabled && isset($labels[$number])) {
				$labels[$number] .= ' *';
			}
		}
		$notice = match ($snapshot['administrator'] ?? 'set') {
			'set' => '', 'disabled' => '   ! ' . $t->t('Reset administrator: 18'), 'unknown' => '   ! ' . $t->t('Administrator unknown'),
			default => '   ! ' . $t->t('Set administrator password: 18'),
		};
		$lines[] = (in_array(false, $available, true) ? $t->t('Actions') . '    * ' . $t->t('Unavailable on this appliance') : $t->t('Actions')) . $notice;
		if ($twoColumns) {
			// The left column is as wide as its longest name, as long as the right column still fits.
			$left = max(26, ...array_map(TextWidth::width(...), array_slice($labels, 0, 9)));
			$left = min($left, max(26, $width - 1 - 10 - max(...array_map(TextWidth::width(...), array_slice($labels, 9)))));
			for ($i = 0; $i < 9; $i++) {
				$lines[] = sprintf('%2d  ', $i) . self::column($labels[$i], $left) . sprintf('  %2d  ', $i + 9) . $labels[$i + 9];
			}
			$lines[] = sprintf('%2d  %s', 18, $labels[18]);
		} else {
			$start = ($page % 4) * 6;
			for ($i = $start; $i < min($start + 6, count($labels)); $i++) {
				$lines[] = sprintf('%2d  %s', $i, $labels[$i]);
			}
			$lines[] = 'M  ' . $t->t('Next menu page');
		}
		$lines[] = 'N  ' . $t->t('Network details') . '   B  ' . $t->t('Boot history') . '   R  ' . $t->t('Refresh') . (($snapshot['twoFactor'] ?? false) ? '   T  ' . $t->t('2FA off') : '');
		$lines = array_map(fn(string $line): string => TextWidth::clip($t->display($line), $width - 1), $lines);
		$lines[0] = "\033[1;36m" . $lines[0] . "\033[0m";
		return "\033[H\033[2J" . implode("\n", $lines) . "\n\nfreesense> ";
	}

	public function network(array $snapshot): string {
		$t = $this->text;
		$lines = [TextWidth::pad($t->t('Gateway') . '  ', 9) . (implode('   ', $snapshot['gateways']) ?: $t->t('No default route'))];
		foreach ($snapshot['interfaces'] as $item) {
			$lines[] = sprintf('%s  %s  %s  MTU %s  MAC %s', $item['role'], $item['device'], $t->t((string)$item['link']), $item['mtu'], $item['mac']);
			$lines[] = '    ' . (implode('  ', $item['addresses']) ?: $t->t('No address assigned'));
		}
		return $t->display(implode("\n", $lines));
	}

	/** Text clipped or padded to a number of display columns. */
	private static function column(string $text, int $columns): string {
		return TextWidth::pad(TextWidth::clip($text, $columns), $columns);
	}
}
