<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/** Status > Wireless: the access points and ad-hoc peers a wireless clone sees (`list scan`), its associated stations (`list sta`) and a rescan. */
final readonly class WirelessScan {
	private const int MAX_ROWS = 512;
	private const string MAC = '[0-9a-f]{2}(?::[0-9a-f]{2}){5}';
	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? static fn(array $argv): CommandOutput => CommandOutput::read($argv, 1048576);
	}

	/** @return array{aps:list<array<string,string>>,stations:list<array<string,string>>} */
	public function read(string $device): array {
		self::requireDevice($device);
		return ['aps' => self::parseScan($this->output([$device, 'list', 'scan'])), 'stations' => self::parseStations($this->output([$device, 'list', 'sta']))];
	}

	/** Start a scan in the background: it takes a few seconds and the page reads the result later. */
	public function rescan(string $device): void {
		self::requireDevice($device);
		if (($this->command)(['/usr/sbin/daemon', '-f', '/sbin/ifconfig', $device, 'scan'])->exitCode !== 0) {
			throw new RuntimeException('The scan could not be started.');
		}
	}

	private function output(array $arguments): string {
		try {
			$result = ($this->command)(['/sbin/ifconfig', ...$arguments]);
		} catch (Throwable) {
			return '';
		}
		return $result->exitCode === 0 ? $result->stdout : '';
	}

	private static function requireDevice(string $device): void {
		if (preg_match('/\A[a-z][a-z0-9_]{0,14}\z/', $device) !== 1) {
			throw new RuntimeException('Invalid wireless device name.');
		}
	}

	/** @return list<array<string,string>> ssid, bssid, channel, rate, rssi, interval, capabilities */
	public static function parseScan(string $output): array {
		$rows = [];
		foreach (array_slice(preg_split('/\R/', $output) ?: [], 1) as $line) {
			// The SSID has spaces; split where the BSSID is.
			if (count($rows) >= self::MAX_ROWS || preg_match('/\A(.*?)\s*(' . self::MAC . ')\s+(.*)\z/i', $line, $match) !== 1) {
				continue;
			}
			$rest = preg_split('/\s+/', trim($match[3])) ?: [];
			$rows[] = ['ssid' => self::plain(trim($match[1])), 'bssid' => strtolower($match[2]), 'channel' => $rest[0] ?? '', 'rate' => $rest[1] ?? '',
				'rssi' => $rest[2] ?? '', 'interval' => $rest[3] ?? '', 'capabilities' => self::plain(implode(' ', array_slice($rest, 4)))];
		}
		return $rows;
	}

	/**
	 * Columns follow the header, which has one RATE column or a TXRATE and an RXRATE one depending on the FreeBSD release.
	 * @return list<array<string,string>> address, aid, channel, rate, rssi, idle, txseq, rxseq, capabilities, flags
	 */
	public static function parseStations(string $output): array {
		$lines = preg_split('/\R/', trim($output)) ?: [];
		$header = preg_split('/\s+/', trim((string)array_shift($lines))) ?: [];
		$map = ['ADDR' => 'address', 'AID' => 'aid', 'CHAN' => 'channel', 'RATE' => 'rate', 'TXRATE' => 'rate', 'RXRATE' => 'rxrate', 'RSSI' => 'rssi',
			'IDLE' => 'idle', 'TXSEQ' => 'txseq', 'RXSEQ' => 'rxseq', 'CAPS' => 'capabilities', 'FLAG' => 'flags', 'ERP' => 'flags'];
		$rows = [];
		foreach ($lines as $line) {
			$cells = preg_split('/\s+/', trim($line)) ?: [];
			if (count($rows) >= self::MAX_ROWS || count($cells) < 2 || preg_match('/\A' . self::MAC . '\z/i', $cells[0]) !== 1) {
				continue;
			}
			$row = array_fill_keys(['address', 'aid', 'channel', 'rate', 'rxrate', 'rssi', 'idle', 'txseq', 'rxseq', 'capabilities', 'flags'], '');
			foreach ($header as $index => $name) {
				$key = $map[$name] ?? null;
				if ($key !== null && isset($cells[$index])) {
					$row[$key] = $cells[$index];
				}
			}
			if ($row['rxrate'] !== '') {
				$row['rate'] .= ' / ' . $row['rxrate'];
			}
			unset($row['rxrate']);
			$row['address'] = strtolower($row['address']);
			$rows[] = array_map(self::plain(...), $row);
		}
		return $rows;
	}

	private static function plain(string $text): string {
		return trim((string)preg_replace('/[\x00-\x1f\x7f]+/', ' ', $text));
	}
}
