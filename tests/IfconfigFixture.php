<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Diagnostics\SnapshotCollector;

require_once __DIR__ . '/FakeSystemFacts.php';

/**
 * Test-only: turns recorded `ifconfig` text into the interface rows the native helper returns, so a fixture written
 * as ifconfig output can feed SnapshotCollector through FakeSystemFacts. Production code never parses this text.
 */
final class IfconfigFixture {
	/** @param string|Closure(array=):string $text evaluated on every read, for fixtures that follow state the test changes */
	public static function collector(string|Closure $text): SnapshotCollector {
		$facts = new FakeSystemFacts();
		$facts->interfaceResolver = static fn(): array => self::rows(is_string($text) ? $text : $text([]));
		return new SnapshotCollector($facts);
	}

	public static function snapshot(string $text): InterfaceSnapshot {
		return InterfaceSnapshot::fromRows(self::rows($text));
	}

	/** @return list<array<string,mixed>> */
	public static function rows(string $text): array {
		$rows = [];
		$current = null;
		foreach (explode("\n", $text) as $line) {
			$line = rtrim($line);
			if ($line === '') {
				continue;
			}
			if (!ctype_space($line[0])) {
				$current = null;
				if (preg_match('/^([\w.-]+): flags=[0-9a-f]+(?:<([^>]*)>)?(?: metric \d+)? mtu (\d+)\b/i', $line, $head)) {
					$rows[] = ['name' => $head[1], 'type' => 'ethernet', 'mtu' => (int)$head[3], 'baudrate' => 0, 'link' => 0,
						'flags' => $head[2] === '' ? [] : explode(',', $head[2]), 'addresses' => []];
					$current = array_key_last($rows);
				}
			} elseif ($current !== null) {
				self::field($rows[$current], ltrim($line));
			}
		}
		return $rows;
	}

	private static function field(array &$row, string $line): void {
		if (preg_match('/^nd6 options=[0-9a-f]+<([^>]*)>/i', $line, $options)) {
			$row['nd6_options'] = $options[1] === '' ? [] : explode(',', $options[1]);
			return;
		}
		[$key, $value] = array_pad(preg_split('/\s+/', $line, 2), 2, '');
		switch ($key) {
			case 'ether':
				if (preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b/i', $value, $match)) {
					$row['mac'] = strtolower($match[0]);
				}
				break;
			case 'inet':
			case 'inet6':
				$row['addresses'][] = self::address($key, $value);
				break;
			case 'media:':
				$row['media'] = self::media($value) + ['status' => $row['media']['status'] ?? ''];
				break;
			case 'status:':
				$row['media'] = ($row['media'] ?? ['type' => '', 'subtype' => '', 'options' => []]);
				$row['media']['status'] = $value;
				break;
			case 'groups:':
				$row['groups'] = preg_split('/\s+/', $value, flags: PREG_SPLIT_NO_EMPTY);
				break;
			case 'vlan:':
				if (preg_match('/^(\d+)(?: vlanproto: (\S+))?(?: vlanpcp: (\d+))?.*?\bparent interface: (\S+)/', $value, $m)) {
					$row['vlan'] = ['tag' => (int)$m[1], 'proto' => $m[2], 'pcp' => $m[3] === '' ? null : (int)$m[3], 'parent' => $m[4]];
				}
				break;
			case 'laggproto':
				if (preg_match('/^(\S+)(?: lagghash (\S+))?/', $value, $m)) {
					$row['lagg'] = ['proto' => $m[1], 'hash' => $m[2] ?? '', 'ports' => $row['lagg']['ports'] ?? []];
				}
				break;
			case 'laggport:':
				if (preg_match('/^(\S+)(?: flags=[0-9a-f]+<([^>]*)>)?/', $value, $m)) {
					$row['lagg']['ports'][] = ['name' => $m[1], 'flags' => ($m[2] ?? '') === '' ? [] : explode(',', $m[2])];
				}
				break;
			case 'ssid':
				if (preg_match('/^("[^"]*"|\S+)(?: channel (\d+))?/', $value, $m)) {
					$row['ssid'] = trim($m[1], '"');
					if (isset($m[2])) {
						$row['channel'] = (int)$m[2];
					}
				}
				break;
			case 'plugged:':
			case 'vendor:':
				$row['sfp'][rtrim($key, ':')] = $value;
				break;
			case 'module':
				if (preg_match('/^temperature: (\S+)\s*C? voltage: (\S+)/', $value, $m)) {
					foreach (['temperature' => $m[1], 'voltage' => $m[2]] as $name => $reading) {
						$row['sfp'][$name] = is_numeric($reading) ? (float)$reading : null;
					}
				}
				break;
			default:
				if (preg_match('/RX power: .*?\(([-\d.]+|-inf) dBm\).*?TX bias: ([\d.]+) mA/', $line, $m)) {
					$row['sfp']['rx_power'][] = is_numeric($m[1]) ? (float)$m[1] : null;
					$row['sfp']['tx_bias'][] = (float)$m[2];
				}
		}
	}

	/** "Ethernet autoselect (1000baseT <full-duplex>)" => type, active subtype, options. */
	private static function media(string $text): array {
		$options = [];
		if (preg_match('/^(.*?)\s*<([^>]*)>\s*$/', $text, $m) && !str_contains($text, '(')) {
			$text = $m[1];
			$options = explode(',', $m[2]);
		}
		if (preg_match('/^(IEEE 802\.11 Wireless Ethernet|Ethernet)\s*(.*)$/', $text, $m)) {
			[$type, $rest] = [$m[1], $m[2]];
		} else {
			[$type, $rest] = ['', $text];
		}
		if (preg_match('/^autoselect \((.*?)(?: <([^>]*)>)?\)$/', $rest, $m)) {
			return ['type' => $type, 'subtype' => $m[1], 'options' => ($m[2] ?? '') === '' ? [] : explode(',', $m[2])];
		}
		return ['type' => $type, 'subtype' => $rest, 'options' => $options];
	}

	private static function address(string $family, string $value): array {
		[$literal, $rest] = array_pad(preg_split('/\s+/', $value, 2), 2, '');
		[$host, $cidr] = array_pad(explode('/', $literal, 2), 2, null);
		$prefix = $cidr === null ? null : (int)$cidr;
		if ($prefix === null && preg_match('/\bprefixlen (\d+)\b/', $rest, $length)) {
			$prefix = (int)$length[1];
		}
		if ($family === 'inet' && $prefix === null && preg_match('/\bnetmask (\S+)/', $rest, $mask)) {
			$bits = preg_match('/^0x[[:xdigit:]]{8}$/iD', $mask[1]) ? hexdec(substr($mask[1], 2)) : ip2long($mask[1]);
			$prefix = $bits === false ? null : substr_count(decbin((int)$bits), '1');
		}
		$fact = ['family' => $family, 'address' => $host, 'prefix' => $prefix];
		if ($family === 'inet6') {
			$fact['flags'] = array_values(array_filter(preg_split('/\s+/', $rest), static fn(string $f): bool => $f !== ''));
		}
		return $fact;
	}
}
