<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use Closure;
use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\CaptivePortal\ZoneSettings;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Signed-in clients: the session table, their anchor rules and pipes, states and accounting. A client is allowed only when
 * its row and rules are both in place; a removal takes the rules away first, so a failure leaves the client blocked.
 */
final readonly class SessionManager {
	public const int CAUSE_USER = 1;
	public const int CAUSE_IDLE = 4;
	public const int CAUSE_TIMEOUT = 5;
	public const int CAUSE_ADMIN = 6;
	public const int CAUSE_NAS_REQUEST = 10;
	public const int CAUSE_NAS_REBOOT = 11;
	public const int CAUSE_PREEMPTED = 13;
	public const int CAUSE_REAUTHENTICATION = 17;

	/**
	 * @param Closure(Closure(DOMDocument):void):void $edit commit a configuration change (pass-through MAC auto entry)
	 * @param Closure():int $now
	 */
	public function __construct(private PortalDatabase $db, private PacketFilter $filter, private PipeRegistry $pipes,
		private Accounting $accounting, private StaticEntries $entries, private PortalLog $log, private Closure $edit, private Closure $now) {}

	public static function zoneId(DOMDocument $doc, string $zone): int {
		$id = (int)PortalConfig::text(PortalConfig::zone($doc, $zone), 'zoneid');
		if ($id < 1 || $id > 57000) throw new RuntimeException('The captive portal zone has no usable zone number. Save its configuration.');
		return $id;
	}

	/** @return list<array<string,int|string|null>> */
	public function sessions(string $zone): array {
		return $this->db->query('SELECT * FROM sessions WHERE zone = ? ORDER BY allow_time, sessionid', [$zone]);
	}

	/** @return ?array<string,int|string|null> */
	public function byAddress(string $zone, string $ip): ?array {
		return $this->db->query('SELECT * FROM sessions WHERE zone = ? AND ip = ?', [$zone, $ip])[0] ?? null;
	}

	/** @return ?array<string,int|string|null> */
	public function find(string $zone, string $sessionId): ?array {
		return $this->db->query('SELECT * FROM sessions WHERE zone = ? AND sessionid = ?', [$zone, $sessionId])[0] ?? null;
	}

	/**
	 * Let an authenticated client through (1.2 portal_allow()).
	 * @param array{ip:string,mac:?string,station:string} $client
	 * @return array{state:'allowed'|'refused'|'expired'|'full',sessionid:string,redirect:string}
	 */
	public function allow(DOMDocument $doc, string $zoneName, array $client, AuthResult $auth, string $password, string $context, string $redirect): array {
		$zone = PortalConfig::zone($doc, $zoneName);
		$zoneId = self::zoneId($doc, $zoneName);
		$now = ($this->now)();
		$username = $auth->username;
		$attributes = $auth->attributes;
		$method = $auth->method;
		$voucher = $context === 'voucher';
		$concurrent = PortalConfig::child($zone, 'noconcurrentlogins');
		$answer = static fn(string $state, string $id = '', string $to = ''): array => ['state' => $state, 'sessionid' => $id, 'redirect' => $to];
		$target = ZoneSettings::url($attributes['url_redirection'] ?? '') ? $attributes['url_redirection']
			: (ZoneSettings::url(PortalConfig::text($zone, 'redirurl')) ? PortalConfig::text($zone, 'redirurl')
			: (ZoneSettings::url($redirect) ? $redirect : ''));

		$autoMac = PortalConfig::has($zone, 'passthrumacadd') && $client['mac'] !== null;
		$existing = $this->byAddress($zoneName, $client['ip']);
		if ($existing !== null) {
			if (PortalConfig::has($zone, 'nomacfilter') || $existing['mac'] === ($client['mac'] ?? '')) {
				$this->log->session($zoneName, (string)$existing['username'], (string)$existing['mac'], $client['ip'], 'CONCURRENT LOGIN - REUSING OLD SESSION');
				return $answer('allowed', (string)$existing['sessionid'], $target);
			}
			// Another card took the address: the old permission was bound to the old card.
			$this->disconnect($doc, $zoneName, $existing, self::CAUSE_PREEMPTED);
			$this->log->session($zoneName, (string)$existing['username'], (string)$existing['mac'], $client['ip'], 'CONCURRENT LOGIN - REUSING IP WITH DIFFERENT MAC ADDRESS');
		}
		if ($concurrent !== null && $username !== 'unauthenticated') {
			$others = array_values(array_filter($this->sessions($zoneName),
				static fn(array $row): bool => strcasecmp((string)$row['username'], $username) === 0));
			if ($others !== []) {
				if ($concurrent->textContent !== 'last') {
					$this->log->session($zoneName, $username, $client['mac'] ?? '', $client['ip'],
						($voucher ? 'CONCURRENT VOUCHER LOGIN' : 'CONCURRENT USER LOGIN') . ' - NOT ALLOWED KEEPING OLD SESSION');
					return $answer('refused');
				}
				foreach ($others as $row) {
					$this->disconnect($doc, $zoneName, $row, self::CAUSE_PREEMPTED);
					$this->log->session($zoneName, $username, (string)$row['mac'], (string)$row['ip'], 'CONCURRENT USER LOGIN - TERMINATING OLD SESSION');
				}
			}
		}
		if ($voucher && ($attributes['session_timeout'] ?? 0) <= 0) return $answer('expired');

		$up = $down = 0;
		if (PortalConfig::has($zone, 'peruserbw')) {
			$up = (int)PortalConfig::text($zone, 'bwdefaultup');
			$down = (int)PortalConfig::text($zone, 'bwdefaultdn');
		}
		if (PortalConfig::has($zone, 'radiusperuserbw')) {
			// RADIUS gives bits per second.
			if (!empty($attributes['bw_up'])) $up = (int)round($attributes['bw_up'] / 1000);
			if (!empty($attributes['bw_down'])) $down = (int)round($attributes['bw_down'] / 1000);
		}
		if ($autoMac) {
			$this->addPassthrough($zoneName, $client, $username, $up, $down, $voucher, $concurrent?->textContent === 'last');
			return $answer('allowed', '', $target);
		}

		$sessionId = bin2hex(random_bytes(8));
		$owner = "session:$sessionId";
		try {
			$pipe = $this->pipes->allocate($zoneName, $owner);
		} catch (RuntimeException $error) {
			$this->log->line($zoneName, 'WARNING!  Captive portal has reached maximum login capacity');
			return $answer('full');
		}
		$number = static fn(string $name): ?int => empty($attributes[$name]) ? null : (int)$attributes[$name];
		$row = ['zone' => $zoneName, 'sessionid' => $sessionId, 'ip' => $client['ip'], 'mac' => $client['mac'] ?? '', 'username' => $username,
			'allow_time' => $now, 'pipeno' => $pipe, 'bpassword' => PortalConfig::has($zone, 'reauthenticate') && !$voucher ? base64_encode($password) : '',
			'session_timeout' => $number('session_timeout'), 'idle_timeout' => $number('idle_timeout'),
			'session_terminate_time' => $number('session_terminate_time'), 'interim_interval' => $number('interim_interval'),
			'traffic_quota' => $number('maxbytes'), 'bw_up' => $up, 'bw_down' => $down, 'authmethod' => $method, 'context' => $context,
			'class' => implode("\n", array_map(base64_encode(...), $attributes['class'] ?? [])), 'activity' => $now, 'acct_start' => $now,
			'carried_in' => 0, 'carried_out' => 0, 'last_interim' => $now, 'station' => $client['station']];
		try {
			$this->db->query('INSERT INTO sessions (' . implode(', ', array_keys($row)) . ') VALUES (:' . implode(', :', array_keys($row)) . ')', $row);
			$this->load($doc, $zoneName, $row);
		} catch (Throwable $error) {
			try {
				$this->remove($zoneName, $zoneId, $row);
			} catch (Throwable) {
				// An anchor load is all or nothing, so nothing was allowed and no record may claim it was.
				$this->pipes->release($zoneName, $owner);
				$this->db->query('DELETE FROM sessions WHERE zone = ? AND sessionid = ?', [$zoneName, $sessionId]);
			}
			throw $error;
		}
		if ($method === 'radius') $this->accounting->send($doc, $zoneName, Accounting::START, $row);
		return $answer('allowed', $sessionId, $target);
	}

	/** Program the pipes and anchor of one session. Also restores a kept session after a restart. */
	public function load(DOMDocument $doc, string $zoneName, array $row): void {
		$zoneId = self::zoneId($doc, $zoneName);
		$pipe = (int)$row['pipeno'];
		$this->filter->pipe($pipe, (int)$row['bw_up']);
		$this->filter->pipe($pipe + 1, (int)$row['bw_down']);
		$bound = !PortalConfig::has(PortalConfig::zone($doc, $zoneName), 'nomacfilter');
		$mac = (string)$row['mac'];
		if ($bound && $mac === '') throw new RuntimeException('MAC filtering needs the MAC address of the client.');
		$this->filter->load(ClientRules::sessionAnchor($zoneId, (string)$row['ip']),
			ClientRules::session($zoneId, (string)$row['ip'], $bound ? $mac : null, $pipe, $pipe + 1));
	}

	/** @return array{in_bytes:int,in_packets:int,out_bytes:int,out_packets:int,last:int} the counters since the rules were loaded */
	public function counters(DOMDocument $doc, string $zoneName, array $row): array {
		return ClientRules::counters($this->filter->counters(ClientRules::sessionAnchor(self::zoneId($doc, $zoneName), (string)$row['ip'])));
	}

	public function disconnect(DOMDocument $doc, string $zoneName, array $row, int $cause, ?int $stopTime = null): void {
		$zoneId = self::zoneId($doc, $zoneName);
		$volume = null;
		if ($row['authmethod'] === 'radius' && $this->accounting->enabled($doc, $zoneName)) {
			try {
				$volume = $this->counters($doc, $zoneName, $row);
			} catch (RuntimeException) {
				$volume = ['in_bytes' => 0, 'in_packets' => 0, 'out_bytes' => 0, 'out_packets' => 0];
			}
		}
		$this->remove($zoneName, $zoneId, $row);
		if ($volume !== null) {
			$stop = $stopTime ?? ($this->now)();
			$this->accounting->send($doc, $zoneName, Accounting::STOP, $row, $volume, $stop - (int)$row['acct_start'], $cause);
		}
	}

	private function remove(string $zoneName, int $zoneId, array $row): void {
		$ip = (string)$row['ip'];
		$this->filter->load(ClientRules::sessionAnchor($zoneId, $ip), '');
		$this->filter->killStates($ip);
		$number = $this->pipes->release($zoneName, 'session:' . $row['sessionid']);
		if ($number !== null) {
			$this->filter->deletePipe($number);
			$this->filter->deletePipe($number + 1);
		}
		$this->db->query('DELETE FROM sessions WHERE zone = ? AND sessionid = ?', [$zoneName, $row['sessionid']]);
	}

	/** @return int how many sessions were ended; a failure is logged and the others still end */
	public function disconnectAll(DOMDocument $doc, string $zoneName, int $cause, string $status): int {
		$ended = 0;
		foreach ($this->sessions($zoneName) as $row) {
			try {
				$this->disconnect($doc, $zoneName, $row, $cause);
				$this->log->session($zoneName, (string)$row['username'], (string)$row['mac'], (string)$row['ip'], $status);
				++$ended;
			} catch (Throwable $error) {
				$this->log->line($zoneName, 'Could not disconnect ' . $row['ip'] . ': ' . $error->getMessage());
			}
		}
		return $ended;
	}

	/** @param array<string,int|string> $values */
	public function update(string $zone, string $sessionId, array $values): void {
		$set = implode(', ', array_map(static fn(string $name): string => "$name = :$name", array_keys($values)));
		$this->db->query("UPDATE sessions SET $set WHERE zone = :zone AND sessionid = :sessionid", $values + ['zone' => $zone, 'sessionid' => $sessionId]);
	}

	/** Reload a session's rules (zeroing its counters), keeping the traffic already counted for the quota. */
	public function reload(DOMDocument $doc, string $zoneName, array $row, array $counters): void {
		$this->update($zoneName, (string)$row['sessionid'], ['carried_in' => (int)$row['carried_in'] + $counters['in_bytes'],
			'carried_out' => (int)$row['carried_out'] + $counters['out_bytes']]);
		$this->load($doc, $zoneName, $row);
	}

	/** The 1.2 "Pass-through MAC Auto Entry": a permanent configuration entry instead of a session. */
	private function addPassthrough(string $zoneName, array $client, string $username, int $up, int $down, bool $voucher, bool $lastLogin): void {
		$mac = PortalRecords::mac((string)$client['mac']) ?? throw new InvalidArgumentException('Invalid client MAC address.');
		$entry = ['action' => 'pass', 'mac' => $mac] + ($up > 0 ? ['bw_up' => (string)$up] : []) + ($down > 0 ? ['bw_down' => (string)$down] : [])
			+ ['username' => $username, 'descr' => $username === 'unauthenticated' ? 'Auto-added' : ($voucher ? "Auto-added for voucher $username" : "Auto-added for user $username")]
			+ ($voucher ? ['logintype' => 'voucher'] : []) + ['ip' => $client['ip']];
		($this->edit)(function (DOMDocument $doc) use ($zoneName, $entry, $username, $mac, $lastLogin): void {
			$records = PortalRecords::Mac->all($doc, $zoneName);
			if ($lastLogin && $username !== 'unauthenticated') {
				// Only the newest login of a user keeps an automatic entry.
				$records = array_values(array_filter($records, static fn(array $record): bool => !isset($record['ip'])
					|| strcasecmp($record['username'] ?? '', $username) !== 0 || ($record['mac'] ?? '') === $mac));
			}
			if (!array_any($records, static fn(array $record): bool => ($record['mac'] ?? '') === $mac)) $records[] = $entry;
			PortalRecords::Mac->write($doc, $zoneName, $records);
			$this->entries->sync($doc, $zoneName, self::zoneId($doc, $zoneName), true);
		});
		$this->log->session($zoneName, $username, $mac, $client['ip'], 'ACCEPT', 'pass-through MAC added');
	}
}
