<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\System\CommandOutput;
use Throwable;

/**
 * The periodic IPsec jobs of 1.2, run from cron every minute (`freesense-ipsec monitor`) with their own intervals:
 *  - keep-alive ping hosts (1.2 ping_hosts.sh with /var/db/ipsecpinghosts, every 240 s): `ping -c 3 -S <local> <pinghost>` for
 *    each enabled phase 2 with "Automatically ping host", skipped while its phase 1 endpoint is a CARP backup;
 *  - keep alive (1.2 ipsec_keepalive.php, every 300 s): connect each phase 2 with "Keep alive" that is down;
 *  - host-name peers (1.2 filterdns-ipsec, every "FQDN Endpoints Resolve Interval", default 60 s): resolve the remote gateways
 *    again and reconfigure IPsec when an answer changed (routes, VTI endpoints and peer-address identities follow the address).
 * State (last run times, last answers) lives in the service state directory. Every step is independent: one failing step is
 * reported and the others still run.
 */
final class IpsecMonitor {
	public const int PING_SECONDS = 240;
	public const int KEEPALIVE_SECONDS = 300;
	public const int RESOLVE_DEFAULT_SECONDS = 60;

	/**
	 * @param Closure(list<string>):int $run argv runner returning the exit code (ping)
	 * @param Closure(DOMDocument):array $reconfigure reapply IPsec after a peer address changed
	 */
	public function __construct(private string $stateDirectory, private IpsecService $service, private ViciClient $vici,
		private ?Closure $run = null, private ?Closure $reconfigure = null) {}

	/** @return list<string> what was done, for the log */
	public function tick(DOMDocument $document, InterfaceSnapshot $snapshot, int $now): array {
		$ipsec = new IpsecSection($document);
		$done = [];
		if (!$ipsec->enabled() || !$this->service->running()) {
			return $done;
		}
		$host = new NativeIpsecHost($document, $snapshot);
		$times = $this->times();
		foreach (['resolve' => fn(): array => $this->resolve($document, $ipsec, $host), 'ping' => fn(): array => $this->ping($ipsec, $host),
			'keepalive' => fn(): array => $this->keepalive($ipsec, $host)] as $job => $step) {
			$interval = match ($job) {
				'ping' => self::PING_SECONDS, 'keepalive' => self::KEEPALIVE_SECONDS,
				default => max(1, (int)($ipsec->text('dns-interval') !== '' ? $ipsec->text('dns-interval') : self::RESOLVE_DEFAULT_SECONDS)),
			};
			if ($now - ($times[$job] ?? 0) < $interval) {
				continue;
			}
			$times[$job] = $now;
			try {
				array_push($done, ...$step());
			} catch (Throwable $error) {
				$done[] = "$job failed: " . $error->getMessage();
			}
		}
		PrivateFile::replace($this->stateDirectory . '/monitor.json', json_encode($times, JSON_THROW_ON_ERROR));
		return $done;
	}

	/** @return list<string> */
	public function ping(IpsecSection $ipsec, IpsecHost $host): array {
		$done = [];
		foreach ($this->pingTargets($ipsec, $host) as ['source' => $source, 'target' => $target]) {
			$argv = ['/sbin/ping', str_contains($target, ':') ? '-6' : '-4', '-c', '3', '-S', $source, $target];
			$code = ($this->run ?? self::defaultRun(...))($argv);
			$done[] = "ping $target from $source: " . ($code === 0 ? 'answered' : 'no answer');
		}
		return $done;
	}

	/** Ping hosts of enabled tunnels whose endpoint is not a CARP backup (GatewayScan builds them like ipsec_setup_gwifs()). @return list<array{source:string,target:string}> */
	public function pingTargets(IpsecSection $ipsec, IpsecHost $host): array {
		$targets = [];
		$scan = new GatewayScan($ipsec, $host);
		foreach ($scan->pingHosts as $entry) {
			$targets[] = $entry;
		}
		return array_values(array_filter($targets, static function (array $entry) use ($ipsec, $host): bool {
			foreach ($ipsec->phase2() as $p2) {
				if (IpsecSection::str($p2, 'pinghost') === $entry['target']) {
					$p1 = $ipsec->phase1ById(IpsecSection::str($p2, 'ikeid'));
					return $p1 === null || !$host->carpBackup(IpsecSection::str($p1, 'interface') ?: 'wan');
				}
			}
			return true;
		}));
	}

	/** @return list<string> */
	public function keepalive(IpsecSection $ipsec, IpsecHost $host): array {
		$wanted = $this->keepaliveConnections($ipsec, $host);
		if ($wanted === []) {
			return [];
		}
		$status = (new IpsecStatus($ipsec, $host))->overview(IpsecStatus::flatten($this->vici->stream('list-sas', 'list-sa')));
		$down = [];
		foreach ($status['rows'] as $row) {
			foreach ($row['down'] ?? [] as $child) {
				$down[$child['conid']] = true;
			}
			if (($row['kind'] ?? '') === 'config' && !($row['mobile'] ?? false)) {
				foreach ($ipsec->phase2Of((string)$row['ikeid']) as $p2) {
					$p1 = $ipsec->phase1ById((string)$row['ikeid']);
					if ($p1 !== null) {
						$down[SwanctlWriter::connectionId($p1, $p2)] = true;
					}
				}
			}
		}
		$done = [];
		foreach ($wanted as $conid) {
			if (isset($down[$conid])) {
				$this->service->initiate('child', $conid);
				$done[] = "keep alive: $conid was down, connect requested";
			}
		}
		return $done;
	}

	/** Child connection names with "Keep alive" on (enabled tunnels, endpoint not a CARP backup). @return list<string> */
	public function keepaliveConnections(IpsecSection $ipsec, IpsecHost $host): array {
		$names = [];
		foreach ($ipsec->phase2() as $p2) {
			$p1 = $ipsec->phase1ById(IpsecSection::str($p2, 'ikeid'));
			if (IpsecSection::str($p2, 'keepalive') !== 'enabled' || IpsecSection::flag($p2, 'disabled') || $p1 === null
				|| IpsecSection::flag($p1, 'disabled') || IpsecSection::flag($p1, 'mobile') || $host->carpBackup(IpsecSection::str($p1, 'interface') ?: 'wan')) {
				continue;
			}
			$names[] = SwanctlWriter::connectionId($p1, $p2);
		}
		return array_values(array_unique($names));
	}

	/** @return list<string> */
	public function resolve(DOMDocument $document, IpsecSection $ipsec, IpsecHost $host): array {
		$scan = new GatewayScan($ipsec, $host);
		if ($scan->hostnames === []) {
			return [];
		}
		$answers = array_intersect_key($scan->remoteGateways, array_flip($scan->hostnames));
		$file = $this->stateDirectory . '/resolved.json';
		$previous = is_file($file) ? json_decode((string)file_get_contents($file), true) : null;
		PrivateFile::replace($file, json_encode($answers, JSON_THROW_ON_ERROR));
		if (!is_array($previous) || $previous === $answers) {
			return [];
		}
		($this->reconfigure ?? fn(DOMDocument $d): array => [])($document);
		return ['peer address changed (' . implode(', ', array_keys(array_diff_assoc($answers, $previous) + array_diff_key($previous, $answers))) . '): IPsec reconfigured'];
	}

	/** @return array<string,int> */
	private function times(): array {
		$file = $this->stateDirectory . '/monitor.json';
		$data = is_file($file) ? json_decode((string)file_get_contents($file), true) : null;
		return is_array($data) ? array_map('intval', $data) : [];
	}

	/** @param list<string> $argv */
	private static function defaultRun(array $argv): int {
		return CommandOutput::read($argv, 65536)->exitCode;
	}
}
