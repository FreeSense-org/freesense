<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use FreeSense\Network\IpLiteral;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Project the live kernel ARP (IPv4) or NDP (IPv6) neighbor cache for an authenticated operator. */
final readonly class NeighborTable {
	private const string MAC = '/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/i';
	private const array FAMILIES = ['arp' => 'inet', 'ndp' => 'inet6'];

	public function __construct(private string $kind, private NeighborNames $names = new NeighborNames(), private MacVendors $vendors = new MacVendors(),
		private NetworkFacts $facts = new SystemInfo()) {
		if (!isset(self::FAMILIES[$kind])) {
			throw new \InvalidArgumentException('Unknown neighbor table.');
		}
	}

	private static function device(mixed $value): string {
		if (!is_string($value) || !SnapshotCollector::validDevice($value)) {
			throw new RuntimeException('Unrecognized neighbor interface.');
		}
		return $value;
	}

	private static function mac(mixed $value): ?string {
		if ($value === null || $value === '(incomplete)') {
			return null;
		}
		if (!is_string($value) || preg_match(self::MAC, $value) !== 1) {
			throw new RuntimeException('Unrecognized neighbor link-layer address.');
		}
		return strtolower($value);
	}

	private static function seconds(mixed $value): ?int {
		if ($value !== null && (!is_int($value) || $value < 0)) {
			throw new RuntimeException('Unrecognized neighbor expiry.');
		}
		return $value;
	}

	/** @return array{state:string,ip:string,mac:?string,device:string,expires:?int,type:string} */
	public static function arpRow(array $raw): array {
		$address = $raw['ip'] ?? null;
		$ip = is_string($address) ? IpLiteral::parse($address) : null;
		$type = $raw['type'] ?? '';
		if ($ip === null || $ip->version() !== 4 || $ip->prefix !== null || !is_string($type) || preg_match('/\A[A-Za-z0-9 ._-]{0,32}\z/', $type) !== 1) {
			throw new RuntimeException('Unrecognized ARP entry.');
		}
		$mac = self::mac($raw['mac'] ?? null);
		$incomplete = $mac === null || ($raw['incomplete'] ?? false) === true;
		return ['state' => $incomplete ? 'incomplete' : (($raw['permanent'] ?? false) === true ? 'permanent' : 'dynamic'),
			'ip' => $address, 'mac' => $mac, 'device' => self::device($raw['interface'] ?? null),
			'expires' => self::seconds($raw['expires'] ?? null), 'type' => $type];
	}

	/** @return array{state:string,ip:string,mac:?string,device:string,expires:?int,nd:string} */
	public static function ndpRow(array $raw): array {
		$address = $raw['ip'] ?? null;
		if (is_string($address) && !str_contains($address, '%') && str_starts_with(strtolower($address), 'fe80:') && is_string($raw['interface'] ?? null)) {
			$address .= '%' . $raw['interface'];
		}
		[$host, $zone] = is_string($address) ? array_pad(explode('%', $address, 2), 2, null) : [null, null];
		$ip = $host === null ? null : IpLiteral::parse($host);
		$nd = $raw['state'] ?? '';
		if ($ip === null || $ip->version() !== 6 || $ip->prefix !== null || ($zone !== null && !SnapshotCollector::validDevice($zone))
			|| !is_string($nd) || preg_match('/\A[A-Za-z]{0,2}\z/', $nd) !== 1) {
			throw new RuntimeException('Unrecognized NDP entry.');
		}
		$mac = self::mac($raw['mac'] ?? null);
		$expires = self::seconds($raw['expires'] ?? null);
		$state = $mac === null ? 'incomplete' : (($raw['permanent'] ?? false) === true ? 'permanent' : ($expires === 0 ? 'expired' : 'dynamic'));
		return ['state' => $state, 'ip' => $address, 'mac' => $mac, 'device' => self::device($raw['interface'] ?? null),
			'expires' => $expires, 'nd' => $nd];
	}

	/** @return list<array> every projected kernel entry, in kernel order */
	public function entries(): array {
		try {
			$list = $this->facts->neighbours(self::FAMILIES[$this->kind]);
		} catch (RuntimeException) {
			throw new RuntimeException('The neighbor table query failed.');
		}
		if (!array_is_list($list)) {
			throw new RuntimeException('Unrecognized neighbor table output.');
		}
		$rows = [];
		foreach ($list as $raw) {
			if (!is_array($raw)) {
				throw new RuntimeException('Unrecognized neighbor entry.');
			}
			$rows[] = $this->kind === 'arp' ? self::arpRow($raw) : self::ndpRow($raw);
		}
		return $rows;
	}

	private static function order(array $first, array $second): int {
		$one = inet_pton(explode('%', $first['ip'], 2)[0]);
		$two = inet_pton(explode('%', $second['ip'], 2)[0]);
		return strcmp($one, $two) ?: strcmp($first['device'], $second['device']);
	}

	/** Add MAC vendors, and names when asked, to the rows about to be shown or searched. */
	private function decorate(array $rows, bool $resolve): array {
		$vendors = $this->vendors->lookup(array_values(array_filter(array_column($rows, 'mac'))));
		foreach ($rows as &$row) {
			if ($row['mac'] !== null && isset($vendors[$row['mac']])) {
				$row['vendor'] = $vendors[$row['mac']];
			}
		}
		unset($row);
		return $resolve ? $this->names->annotate($rows) : [$rows, false];
	}

	public function read(NeighborFilter $filter): array {
		$all = $this->entries();
		$counts = array_fill_keys(array_slice(NeighborFilter::STATES[$this->kind], 1), 0);
		$devices = [];
		foreach ($all as $row) {
			++$counts[$row['state']];
			$devices[$row['device']] = true;
		}
		$scoped = array_values(array_filter($all, $filter->inScope(...)));
		usort($scoped, self::order(...));
		$limited = false;
		if ($filter->search === '') {
			$matched = count($scoped);
			[$rows, $limited] = $this->decorate(array_slice($scoped, 0, $filter->limit), $filter->resolve);
		} else {
			// A search can match a name or vendor, so decorate every candidate before the limit applies.
			[$candidates, $limited] = $this->decorate($scoped, $filter->resolve);
			$hits = array_values(array_filter($candidates, $filter->matchesSearch(...)));
			$matched = count($hits);
			$rows = array_slice($hits, 0, $filter->limit);
		}
		return ['kind' => $this->kind, 'rows' => $rows, 'total' => count($all), 'matched' => $matched,
			'truncated' => $matched > count($rows), 'devices' => array_keys($devices), 'counts' => $counts,
			'resolutionLimited' => $limited];
	}
}
