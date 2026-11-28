<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ntp;

use Closure;
use DOMDocument;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\CommandOutput;
use Throwable;

/**
 * Status > NTP: the peer table, the summary tiles and the GPS position, read through base ntpq as the pinned status_ntpd.php
 * does (`ntpq -pnw`, `ntpq -c associations`, `ntpq -c clockvar`), parsed without a shell pipeline.
 */
final readonly class NtpStatus {
	public const string NTPQ = '/usr/bin/ntpq';
	private const int MAX_OUTPUT = 131072;
	private const int MAX_PEERS = 64;
	public const array STATES = [
		' ' => 'Unreach/Pending', '*' => 'Active Peer', '+' => 'Candidate', 'o' => 'PPS Peer', '#' => 'Selected', '.' => 'Excess Peer',
		'x' => 'False Ticker', '-' => 'Outlier',
	];
	/** label => [filter key, badge tone] as in 1.2 */
	public const array BADGES = [
		'Active Peer' => ['active', 'online'], 'PPS Peer' => ['pps', 'online'], 'Candidate' => ['candidate', 'info'],
		'Selected' => ['selected', 'info'], 'Excess Peer' => ['excess', 'idle'], 'Pool Placeholder' => ['pool', 'idle'],
		'Unreach/Pending' => ['pending', 'pending'], 'Outlier' => ['outlier', 'warn'], 'False Ticker' => ['falseticker', 'error'],
	];

	private Closure $command;

	/** @param ?Closure(list<string>, ?int): CommandOutput $command */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	public function read(DOMDocument $document): array {
		$settings = NtpSettings::fromDocument($document);
		$allowQuery = !$settings->defaults['noquery'];
		foreach ($settings->restrictions as $row) {
			if (self::covers($row['acl_network'], $row['mask'], '127.0.0.1') || self::covers($row['acl_network'], $row['mask'], '::1')) {
				$allowQuery = !$row['noquery'];
			}
		}
		$data = ['enabled' => $settings->enabled, 'queryAllowed' => $allowQuery, 'installed' => true, 'peers' => [], 'gps' => null];
		if ($settings->enabled && $allowQuery) {
			$family = ConfigSection::find($document, 'system')->flag('ipv6allow') ? [] : ['-4'];
			try {
				$peers = $this->ntpq(['-pnw', ...$family]);
				$associations = $this->ntpq(['-c', 'associations', ...$family]);
				$data['peers'] = self::peers($peers, $associations);
				if ($settings->gps['gpsport'] !== '' || $settings->gps['legacyport'] !== '') {
					$data['gps'] = self::gps($this->ntpq(['-c', 'clockvar', ...$family]));
				}
			} catch (Throwable) {
				$data['installed'] = is_executable(self::NTPQ);
			}
		}
		return $data + ['summary' => self::summary($data['peers'])];
	}

	private function ntpq(array $arguments): string {
		$result = ($this->command)(['/usr/bin/timeout', '-k', '1', '5', self::NTPQ, ...$arguments], self::MAX_OUTPUT);
		$text = preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $result->stdout) ?? '';
		return preg_match('//u', $text) === 1 ? $text : '';
	}

	/** Join the wrapped continuation lines of ntpq's wide output and drop the two heading lines. @return list<string> */
	public static function lines(string $output, bool $wrapped = true): array {
		$lines = preg_split('/\r?\n/', $output) ?: [];
		$rows = [];
		foreach (array_slice($lines, 2) as $line) {
			if (trim($line) === '') continue;
			if ($wrapped && $rows !== [] && preg_match('/\A\s{2,}\S/', $line) === 1 && count(preg_split('/\s+/', trim(end($rows))) ?: []) < 10) {
				$rows[count($rows) - 1] .= ' ' . trim($line);
				continue;
			}
			$rows[] = $line;
		}
		return $rows;
	}

	public static function peers(string $peerOutput, string $associationOutput): array {
		$associations = [];
		foreach (self::lines($associationOutput, false) as $line) {
			$f = preg_split('/\s+/', trim($line)) ?: [];
			if (count($f) < 9) continue;
			$associations[] = ['assid' => $f[1], 'status_word' => $f[2], 'conf' => $f[3], 'reach' => $f[4], 'auth' => $f[5],
				'condition' => $f[6], 'last_event' => $f[7], 'cnt' => $f[8]];
		}
		$peers = [];
		foreach (self::lines($peerOutput) as $i => $line) {
			if (count($peers) >= self::MAX_PEERS) break;
			$char = $line[0];
			$f = preg_split('/\s+/', trim(substr($line, 1))) ?: [];
			if (count($f) < 10) continue;
			$status = $char === ' ' && $f[1] === '.POOL.' ? 'Pool Placeholder' : (self::STATES[$char] ?? 'Unknown');
			[$key, $tone] = self::BADGES[$status] ?? ['unknown', 'unknown'];
			$a = $associations[$i] ?? [];
			$peers[] = ['status' => $status, 'state' => $key, 'tone' => $tone, 'server' => $f[0], 'refid' => $f[1], 'stratum' => $f[2],
				'type' => $f[3], 'when' => $f[4], 'poll' => $f[5], 'reach' => $f[6], 'delay' => $f[7], 'offset' => $f[8], 'jitter' => $f[9],
				'assid' => $a['assid'] ?? '', 'status_word' => $a['status_word'] ?? '', 'auth' => $a['auth'] ?? ''];
		}
		return $peers;
	}

	/** The tiles: synchronized peer, this server's stratum, reachable of configured peers (pool placeholders not counted). */
	public static function summary(array $peers): array {
		$configured = 0;
		$reachable = 0;
		$active = null;
		foreach ($peers as $peer) {
			if ($peer['state'] === 'pool') continue;
			$configured++;
			if ($peer['state'] !== 'pending') $reachable++;
			if ($active === null && in_array($peer['state'], ['active', 'pps'], true)) $active = $peer;
		}
		return ['synced' => $active !== null, 'server' => $active['server'] ?? null,
			'stratum' => $active !== null && ctype_digit($active['stratum']) ? (int)$active['stratum'] + 1 : null,
			'reachable' => $reachable, 'configured' => $configured];
	}

	/** The GPS fix from the reference clock's last timecode (GPRMC, GPGGA, GPGLL or PGRMF), or null without one. */
	public static function gps(string $clockvar): ?array {
		if (preg_match('/timecode="([^"]{1,200})"/', $clockvar, $m) !== 1) return null;
		$f = preg_split('/[,*]+/', $m[1]) ?: [];
		$kind = substr($f[0] ?? '', -5);
		$fix = match ($kind) {
			'GPRMC', 'GNRMC' => ['ok' => ($f[2] ?? '') === 'A', 'lat' => [3, 4], 'lon' => [5, 6]],
			'GPGGA', 'GNGGA' => ['ok' => ($f[6] ?? '0') !== '0', 'lat' => [2, 3], 'lon' => [4, 5], 'alt' => [9, 10], 'sat' => 7],
			'GPGLL', 'GNGLL' => ['ok' => ($f[6] ?? '') === 'A', 'lat' => [1, 2], 'lon' => [3, 4]],
			'PGRMF' => ['ok' => ($f[11] ?? '0') !== '0', 'lat' => [6, 7], 'lon' => [8, 9]],
			default => null,
		};
		if ($fix === null) return null;
		$coordinate = static function (array $f, int $value, int $direction, int $degrees, string $positive): ?float {
			$text = $f[$value] ?? '';
			if (preg_match('/\A[0-9]{4,5}(?:\.[0-9]+)?\z/', $text) !== 1) return null;
			$result = (float)substr($text, 0, $degrees) + (float)substr($text, $degrees) / 60.0;
			return round(($f[$direction] ?? '') === $positive ? $result : -$result, 6);
		};
		$lat = $coordinate($f, $fix['lat'][0], $fix['lat'][1], 2, 'N');
		$lon = $coordinate($f, $fix['lon'][0], $fix['lon'][1], 3, 'E');
		return ['ok' => $fix['ok'], 'sentence' => $kind, 'latitude' => $lat, 'longitude' => $lon,
			'altitude' => isset($fix['alt']) && is_numeric($f[$fix['alt'][0]] ?? null) ? $f[$fix['alt'][0]] . ' ' . ($f[$fix['alt'][1]] ?? '') : null,
			'satellites' => isset($fix['sat']) && ctype_digit($f[$fix['sat']] ?? '') ? (int)$f[$fix['sat']] : null];
	}

	private static function covers(string $network, string $prefix, string $address): bool {
		$net = @inet_pton($network);
		$addr = @inet_pton($address);
		if ($net === false || $addr === false || strlen($net) !== strlen($addr) || !ctype_digit($prefix)) return false;
		$bits = (int)$prefix;
		for ($i = 0; $i < strlen($net) && $bits > 0; $i++, $bits -= 8) {
			$mask = $bits >= 8 ? 0xff : (0xff << (8 - $bits)) & 0xff;
			if ((ord($net[$i]) & $mask) !== (ord($addr[$i]) & $mask)) return false;
		}
		return true;
	}
}
