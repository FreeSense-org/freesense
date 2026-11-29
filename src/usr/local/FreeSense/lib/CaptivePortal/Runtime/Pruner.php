<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use Closure;
use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use Throwable;

/**
 * The minute pass of each enabled zone (1.2 captiveportal_prune_old()): hard, terminate and idle timeouts, voucher time,
 * traffic quota, accounting updates and reauthentication. One session that fails does not stop the others.
 */
final readonly class Pruner {
	/** @param Closure():int $now */
	public function __construct(private SessionManager $sessions, private PortalAuthenticator $authenticator, private Accounting $accounting,
		private PortalDatabase $db, private PortalLog $log, private Closure $now) {}

	public function prune(DOMDocument $doc): void {
		foreach (PortalConfig::zones($doc) as $name => $zone) {
			if (!PortalConfig::has($zone, 'enable')) continue;
			foreach ($this->sessions->sessions($name) as $row) {
				try {
					$this->session($doc, $name, $row);
				} catch (Throwable $error) {
					$this->log->line($name, 'Could not check the session of ' . $row['ip'] . ': ' . $error->getMessage());
				}
			}
			$reset = (int)PortalConfig::text($zone, 'freelogins_resettimeout');
			if ($reset > 0) $this->db->query('DELETE FROM credits WHERE zone = ? AND first_seen + ? <= ?', [$name, $reset * 3600, ($this->now)()]);
		}
	}

	private function session(DOMDocument $doc, string $name, array $row): void {
		$zone = PortalConfig::zone($doc, $name);
		$now = ($this->now)();
		$number = static fn(string $field): int => (int)PortalConfig::text($zone, $field);
		$own = static fn(string $column): int => (int)($row[$column] ?? 0);

		$hard = $number('timeout') * 60;
		if (PortalConfig::has($zone, 'radiussession_timeout') && $own('session_timeout') > 0) $hard = $own('session_timeout');
		$age = $now - (int)$row['allow_time'];
		if (($hard > 0 && $age >= $hard) || ($row['context'] === 'voucher' && $own('session_timeout') > 0 && $age >= $own('session_timeout'))
			|| ($own('session_terminate_time') > 0 && $now >= $own('session_terminate_time'))) {
			$this->end($doc, $name, $row, SessionManager::CAUSE_TIMEOUT, 'SESSION TIMEOUT');
			return;
		}
		$idle = $own('idle_timeout') ?: $number('idletimeout') * 60;
		$quota = PortalConfig::has($zone, 'radiustraffic_quota') && $own('traffic_quota') > 0 ? $own('traffic_quota') : $number('trafficquota') * 1048576;
		$mode = $row['authmethod'] === 'radius' && $this->accounting->enabled($doc, $name) ? PortalConfig::text($zone, 'reauthenticateacct') : '';
		$counters = $idle > 0 || $quota > 0 || ($mode !== '' && $mode !== 'none') ? $this->sessions->counters($doc, $name, $row) : null;
		if ($idle > 0) {
			$activity = max((int)$row['activity'], $counters['last']);
			if ($activity > (int)$row['activity']) $this->sessions->update($name, (string)$row['sessionid'], ['activity' => $activity]);
			if ($now - $activity >= $idle) {
				$this->end($doc, $name, $row, SessionManager::CAUSE_IDLE, 'IDLE TIMEOUT', PortalConfig::has($zone, 'includeidletime') ? $now : $activity);
				return;
			}
		}
		if ($quota > 0 && $counters['in_bytes'] + $counters['out_bytes'] + (int)$row['carried_in'] + (int)$row['carried_out'] > $quota) {
			$this->end($doc, $name, $row, SessionManager::CAUSE_NAS_REQUEST, 'QUOTA EXCEEDED');
			return;
		}

		if ($mode === 'stopstart' || $mode === 'stopstartfreeradius') {
			$seconds = $mode === 'stopstartfreeradius' ? 60 : $now - (int)$row['acct_start'];
			$this->accounting->send($doc, $name, Accounting::STOP, $row, $counters, $seconds, SessionManager::CAUSE_NAS_REQUEST);
			$this->sessions->reload($doc, $name, $row, $counters);
			$this->sessions->update($name, (string)$row['sessionid'], ['acct_start' => $now]);
			$this->accounting->send($doc, $name, Accounting::START, $row);
		} elseif ($mode === 'interimupdate' && $own('interim_interval') > 0 && $now - (int)$row['last_interim'] >= max(60, $own('interim_interval'))) {
			$this->accounting->send($doc, $name, Accounting::INTERIM, $row, $counters, $now - (int)$row['acct_start']);
			$this->sessions->update($name, (string)$row['sessionid'], ['last_interim' => $now]);
		}

		if (PortalConfig::has($zone, 'reauthenticate') && $row['context'] !== 'voucher') $this->reauthenticate($doc, $name, $row);
	}

	private function reauthenticate(DOMDocument $doc, string $name, array $row): void {
		$password = (string)base64_decode((string)$row['bpassword'], true);
		$result = $this->authenticator->authenticate($doc, $name, (string)$row['username'], $password,
			['mac' => $row['mac'] === '' ? null : (string)$row['mac'], 'ip' => (string)$row['ip'], 'port' => (int)$row['pipeno'], 'station' => (string)$row['station']],
			(string)$row['context']);
		if ($result->accepted === false) {
			$this->end($doc, $name, $row, SessionManager::CAUSE_REAUTHENTICATION, 'DISCONNECT - REAUTHENTICATION FAILED');
			return;
		}
		if ($result->accepted !== true) return;
		if ($result->method !== $row['authmethod']) {
			$this->sessions->update($name, (string)$row['sessionid'], ['authmethod' => $result->method]);
			$this->log->session($name, (string)$row['username'], (string)$row['mac'], (string)$row['ip'], 'CHANGED AUTHENTICATION SERVER');
		}
		if (PortalConfig::has(PortalConfig::zone($doc, $name), 'radiusperuserbw')) {
			$up = empty($result->attributes['bw_up']) ? (int)$row['bw_up'] : (int)round($result->attributes['bw_up'] / 1000);
			$down = empty($result->attributes['bw_down']) ? (int)$row['bw_down'] : (int)round($result->attributes['bw_down'] / 1000);
			if ($up !== (int)$row['bw_up'] || $down !== (int)$row['bw_down']) {
				$this->sessions->update($name, (string)$row['sessionid'], ['bw_up' => $up, 'bw_down' => $down]);
				$this->sessions->load($doc, $name, ['bw_up' => $up, 'bw_down' => $down] + $row);
			}
		}
	}

	private function end(DOMDocument $doc, string $name, array $row, int $cause, string $status, ?int $stop = null): void {
		$this->sessions->disconnect($doc, $name, $row, $cause, $stop);
		$this->log->session($name, (string)$row['username'], (string)$row['mac'], (string)$row['ip'], $status);
	}
}
