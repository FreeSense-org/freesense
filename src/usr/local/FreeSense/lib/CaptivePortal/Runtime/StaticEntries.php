<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use Closure;
use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalRecords;
use InvalidArgumentException;
use RuntimeException;

/**
 * The pass-through MAC, allowed IP and allowed hostname anchors of a zone, kept equal to the configuration: new and changed
 * entries are loaded, anchors of removed entries are emptied. A disabled zone has none.
 */
final readonly class StaticEntries {
	/** @param Closure(string):list<string> $resolve the IPv4 addresses of a hostname */
	public function __construct(private PortalDatabase $db, private PacketFilter $filter, private PipeRegistry $pipes, private Closure $resolve) {}

	public static function resolver(): Closure {
		return static function (string $host): array {
			$addresses = gethostbynamel($host);
			return $addresses === false ? [] : $addresses;
		};
	}

	/** @param bool $reload load every anchor again, for example after the kernel lost them at boot */
	public function sync(DOMDocument $doc, string $zoneName, int $zoneId, bool $enabled, bool $reload = false): void {
		$wanted = $enabled ? $this->wanted($doc, $zoneName, $zoneId) : [];
		$loaded = [];
		foreach ($this->db->query('SELECT anchor, digest FROM anchors WHERE zone = ?', [$zoneName]) as $row) $loaded[$row['anchor']] = $row['digest'];
		// Removed permissions go first, so a failure part way leaves less allowed, never more.
		foreach (array_diff_key($loaded, $wanted) as $anchor => $digest) {
			$this->filter->load((string)$anchor, '');
			$owner = "static:$anchor";
			$number = $this->pipes->release($zoneName, $owner);
			if ($number !== null) {
				$this->filter->deletePipe($number);
				$this->filter->deletePipe($number + 1);
			}
			$this->db->query('DELETE FROM anchors WHERE zone = ? AND anchor = ?', [$zoneName, $anchor]);
		}
		foreach ($wanted as $anchor => $entry) {
			if (!$reload && ($loaded[$anchor] ?? null) === $entry['digest']) continue;
			$pipe = $this->pipes->allocate($zoneName, "static:$anchor");
			$this->filter->pipe($pipe, $entry['up']);
			$this->filter->pipe($pipe + 1, $entry['down']);
			$this->db->query('INSERT OR REPLACE INTO anchors (zone, anchor, digest) VALUES (?, ?, ?)', [$zoneName, $anchor, '']);
			$this->filter->load((string)$anchor, ($entry['rules'])($pipe, $pipe + 1));
			$this->db->query('UPDATE anchors SET digest = ? WHERE zone = ? AND anchor = ?', [$entry['digest'], $zoneName, $anchor]);
		}
		if ($enabled) $this->refreshHostnames($doc, $zoneName, $zoneId);
	}

	/** @return array<string,array{digest:string,up:int,down:int,rules:Closure(int,int):string}> */
	private function wanted(DOMDocument $doc, string $zoneName, int $zoneId): array {
		$zone = PortalConfig::zone($doc, $zoneName);
		$perUser = PortalConfig::has($zone, 'peruserbw');
		$wanted = [];
		$add = static function (string $anchor, int $up, int $down, Closure $rules) use (&$wanted): void {
			$wanted[$anchor] = ['digest' => hash('sha256', "$up\0$down\0" . $rules(1, 2)), 'up' => $up, 'down' => $down, 'rules' => $rules];
		};
		foreach (PortalRecords::Mac->all($doc, $zoneName) as $record) {
			$mac = PortalRecords::mac($record['mac'] ?? '');
			if ($mac === null || ($record['action'] ?? '') !== 'pass') continue;
			// Entries added automatically after a sign-in keep the zone's default bandwidth.
			$auto = isset($record['logintype']) || isset($record['ip']);
			$up = (int)($record['bw_up'] ?? 0) ?: ($auto && $perUser ? (int)PortalConfig::text($zone, 'bwdefaultup') : 0);
			$down = (int)($record['bw_down'] ?? 0) ?: ($auto && $perUser ? (int)PortalConfig::text($zone, 'bwdefaultdn') : 0);
			$add(ClientRules::macAnchor($zoneId, $mac), $up, $down,
				static fn(int $a, int $b): string => ClientRules::passthrough($zoneId, $mac, $a, $b));
		}
		foreach (PortalRecords::Ip->all($doc, $zoneName) as $record) {
			$ip = $record['ip'] ?? '';
			$prefix = (int)($record['sn'] ?? 32) ?: 32;
			if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || $prefix < 1 || $prefix > 32) continue;
			$direction = $record['dir'] ?? 'both';
			$add(ClientRules::addressAnchor($zoneId, $ip, $prefix), (int)($record['bw_up'] ?? 0), (int)($record['bw_down'] ?? 0),
				static fn(int $a, int $b): string => ClientRules::allowed($zoneId, "$ip/$prefix", $direction ?: 'both', $a, $b));
		}
		foreach (PortalRecords::Hostname->all($doc, $zoneName) as $index => $record) {
			if (!isset($record['hostname'])) continue;
			$table = ClientRules::hostTable($zoneId, $index);
			$direction = $record['dir'] ?? 'both';
			$add(ClientRules::hostAnchor($zoneId, $index), (int)($record['bw_up'] ?? 0), (int)($record['bw_down'] ?? 0),
				static fn(int $a, int $b): string => ClientRules::allowed($zoneId, "<$table>", $direction ?: 'both', $a, $b, $table)
					. '# ' . hash('sha256', $record['hostname']) . "\n");
		}
		return $wanted;
	}

	/** Fill the hostname tables. A name that does not resolve keeps its previous addresses. */
	public function refreshHostnames(DOMDocument $doc, string $zoneName, int $zoneId): void {
		foreach (PortalRecords::Hostname->all($doc, $zoneName) as $index => $record) {
			if (!PortalRecords::Hostname->usable($record)) continue;
			$addresses = array_values(array_filter(array_slice(($this->resolve)($record['hostname']), 0, 256),
				static fn(string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && $ip !== '0.0.0.0'));
			if ($addresses === []) continue;
			try {
				$this->filter->replaceTable(ClientRules::hostAnchor($zoneId, $index), ClientRules::hostTable($zoneId, $index), $addresses);
			} catch (RuntimeException | InvalidArgumentException $error) {
				syslog(LOG_WARNING, "captive portal $zoneName: " . $error->getMessage());
			}
		}
	}
}
