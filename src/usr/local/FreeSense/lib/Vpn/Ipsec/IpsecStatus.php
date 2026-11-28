<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * Status > IPsec Overview rows from VICI `list-sa` events and the stored tunnels, following the pinned status_ipsec.php:
 * one row per IKE SA (sorted by connection name and unique id) with its child SAs and the configured phase 2 entries that
 * are down, then one row per enabled phase 1 without an IKE SA (Disconnected, or Waiting for the mobile phase 1).
 * Pure: the caller supplies the events. Rows carry only display facts and connection names, never keys.
 */
final readonly class IpsecStatus {
	public function __construct(private IpsecSection $ipsec, private IpsecHost $host) {}

	/** @param list<array<string,mixed>> $events VICI list-sa event messages ({con-name: {...}}) @return list<array<string,mixed>> */
	public static function flatten(array $events): array {
		$sas = [];
		foreach ($events as $event) {
			foreach ($event as $name => $sa) {
				if (!is_array($sa)) {
					continue;
				}
				$children = [];
				foreach (is_array($sa['child-sas'] ?? null) ? $sa['child-sas'] : [] as $child) {
					if (is_array($child)) {
						$children[] = $child;
					}
				}
				$sa['con-id'] = (string)$name;
				$sa['child-sas'] = $children;
				$sas[] = $sa;
			}
		}
		return $sas;
	}

	/** [ikeid, reqid] of a connection name (ipsec_id_by_conid()). @return array{string,string} */
	public function idsOf(string $conid): array {
		if ($conid === 'con-mobile') {
			foreach ($this->ipsec->phase1() as $p1) {
				if (IpsecSection::flag($p1, 'mobile')) {
					$conid = 'con' . IpsecSection::str($p1, 'ikeid');
				}
			}
		}
		if (str_starts_with($conid, 'con')) {
			$conid = substr($conid, 3);
		}
		$parts = explode('_', $conid, 2);
		return [$parts[0], $parts[1] ?? ''];
	}

	/** @param list<array<string,mixed>> $sas flattened IKE SAs @return array{rows:list<array<string,mixed>>,summary:array<string,int>} */
	public function overview(array $sas): array {
		usort($sas, static fn(array $a, array $b): int => strnatcmp((string)$a['con-id'], (string)$b['con-id'])
			?: ((int)($a['uniqueid'] ?? 0) <=> (int)($b['uniqueid'] ?? 0)));
		$rows = [];
		$connected = [];
		$summary = ['up' => 0, 'connecting' => 0, 'down' => 0, 'waiting' => 0, 'children' => 0];
		foreach ($sas as $sa) {
			[$ikeid] = $this->idsOf((string)$sa['con-id']);
			$p1 = $this->ipsec->phase1ById($ikeid);
			$connected[$p1 !== null ? $ikeid : $sa['con-id']] = true;
			$p2s = $p1 === null ? [] : $this->ipsec->phase2Of($ikeid);
			$up = [];
			$children = [];
			usort($sa['child-sas'], static fn(array $a, array $b): int => strnatcmp((string)($a['name'] ?? ''), (string)($b['name'] ?? ''))
				?: ((int)($a['uniqueid'] ?? 0) <=> (int)($b['uniqueid'] ?? 0)));
			foreach ($sa['child-sas'] as $child) {
				[$childIke, $childReq] = $this->idsOf((string)($child['name'] ?? ''));
				$descr = '';
				$uniqid = '';
				if ($childReq !== '') {
					$up[$childReq] = true;
					foreach ($p2s as $p2) {
						if (IpsecSection::str($p2, 'reqid') === $childReq) {
							$descr = IpsecSection::str($p2, 'descr');
							$uniqid = IpsecSection::str($p2, 'uniqid');
						}
					}
				} else {
					if ($p1 !== null && IpsecSection::str($p1, 'iketype') === 'ikev2' && !IpsecSection::flag($p1, 'splitconn')) {
						foreach ($p2s as $p2) {
							$up[IpsecSection::str($p2, 'reqid')] = true;
						}
					}
					$descr = count($p2s) > 1 ? 'Multiple' : ($p2s === [] ? '' : IpsecSection::str($p2s[0], 'descr'));
					$uniqid = count($p2s) === 1 ? IpsecSection::str($p2s[0], 'uniqid') : '';
				}
				$children[] = [
					'state' => (string)($child['state'] ?? ''), 'name' => (string)($child['name'] ?? ''), 'uniqueid' => (string)($child['uniqueid'] ?? ''),
					'descr' => $descr, 'uniqid' => $uniqid,
					'local' => array_map([self::class, 'network'], self::strings($child['local-ts'] ?? [])),
					'remote' => array_map([self::class, 'network'], self::strings($child['remote-ts'] ?? [])),
					'spiIn' => (string)($child['spi-in'] ?? ''), 'spiOut' => (string)($child['spi-out'] ?? ''),
					'rekey' => (int)($child['rekey-time'] ?? 0), 'life' => (int)($child['life-time'] ?? 0), 'install' => (int)($child['install-time'] ?? 0),
					'algorithms' => self::algorithms($child + ['esn' => $child['esn'] ?? '']),
					'ipcomp' => (($child['cpi-in'] ?? '') !== '' || ($child['cpi-out'] ?? '') !== '') ? trim(($child['cpi-in'] ?? '') . ' ' . ($child['cpi-out'] ?? '')) : '',
					'bytesIn' => (int)($child['bytes-in'] ?? 0), 'bytesOut' => (int)($child['bytes-out'] ?? 0),
					'packetsIn' => (int)($child['packets-in'] ?? 0), 'packetsOut' => (int)($child['packets-out'] ?? 0),
				];
			}
			$down = [];
			if ($p1 !== null && !IpsecSection::flag($p1, 'mobile')) {
				foreach ($p2s as $p2) {
					if (!isset($up[IpsecSection::str($p2, 'reqid')]) && !IpsecSection::flag($p2, 'disabled')) {
						$down[] = $this->downChild($p1, $p2);
					}
				}
			}
			$state = (string)($sa['state'] ?? '');
			$initiator = ($sa['initiator'] ?? '') === 'yes';
			$status = $state === 'ESTABLISHED' ? 'connected' : ($state === 'CONNECTING' ? 'connecting' : 'other');
			$summary[$status === 'connected' ? 'up' : ($status === 'connecting' ? 'connecting' : 'down')]++;
			$summary['children'] += count($children);
			$rows[] = [
				'kind' => 'sa', 'status' => $status, 'state' => $state, 'conid' => (string)$sa['con-id'], 'uniqueid' => (string)($sa['uniqueid'] ?? ''),
				'ikeid' => $p1 !== null ? $ikeid : '', 'descr' => $p1 !== null ? IpsecSection::str($p1, 'descr') : '',
				'established' => (int)($sa['established'] ?? 0), 'version' => (string)($sa['version'] ?? ''), 'role' => $initiator ? 'Initiator' : 'Responder',
				'local' => ['id' => self::identity($sa['local-id'] ?? '', 'Unknown'), 'host' => self::endpoint($sa['local-host'] ?? '', $sa['local-port'] ?? ''),
					'nat' => isset($sa['nat-local']), 'spi' => (string)($initiator ? ($sa['initiator-spi'] ?? '') : ($sa['responder-spi'] ?? ''))],
				'remote' => ['id' => self::identity($sa['remote-id'] ?? '', ''), 'user' => (string)($sa['remote-xauth-id'] ?? $sa['remote-eap-id'] ?? ''),
					'host' => self::endpoint($sa['remote-host'] ?? '', $sa['remote-port'] ?? ''), 'nat' => isset($sa['nat-remote']),
					'spi' => (string)($initiator ? ($sa['responder-spi'] ?? '') : ($sa['initiator-spi'] ?? '')),
					'vips' => self::strings($sa['remote-vips'] ?? [])],
				'rekey' => (int)($sa['rekey-time'] ?? 0), 'reauth' => (int)($sa['reauth-time'] ?? 0),
				'algorithms' => self::algorithms($sa), 'children' => $children, 'down' => $down,
			];
		}
		foreach ($this->ipsec->phase1() as $p1) {
			$ikeid = IpsecSection::str($p1, 'ikeid');
			if (IpsecSection::flag($p1, 'disabled') || isset($connected[$ikeid])) {
				continue;
			}
			$mobile = IpsecSection::flag($p1, 'mobile');
			$summary[$mobile ? 'waiting' : 'down']++;
			$local = SwanctlWriter::identity($p1, 'local', [], $this->host);
			$peer = $mobile ? null : SwanctlWriter::identity($p1, 'peer', [IpsecSection::str($p1, 'remote-gateway') => IpsecSection::str($p1, 'remote-gateway')], $this->host);
			$src = GatewayScan::localAddresses($p1, $this->host);
			$rows[] = [
				'kind' => 'config', 'status' => $mobile ? 'waiting' : 'down', 'conid' => SwanctlWriter::connectionId($p1), 'ikeid' => $ikeid,
				'descr' => IpsecSection::str($p1, 'descr'), 'mobile' => $mobile, 'version' => Catalog::IKE_TYPES[IpsecSection::str($p1, 'iketype')] ?? '',
				'local' => ['id' => ($local[1] ?? '') !== '' ? $local[1] : 'Unknown', 'host' => $src === '' ? 'Unknown' : str_replace(',', ', ', $src)],
				'remote' => $mobile ? ['id' => 'Mobile Clients', 'host' => 'Awaiting connections']
					: ['id' => ($peer[1] ?? '') !== '' ? $peer[1] : 'Unknown', 'host' => IpsecSection::str($p1, 'remote-gateway') ?: 'Unknown'],
				'children' => [], 'down' => [],
			];
		}
		return ['rows' => $rows, 'summary' => $summary];
	}

	/** @param array<string,mixed> $p1 @param array<string,mixed> $p2 @return array<string,string> */
	private function downChild(array $p1, array $p2): array {
		$mode = IpsecSection::str($p2, 'mode');
		return ['conid' => SwanctlWriter::connectionId($p1, $p2), 'descr' => IpsecSection::str($p2, 'descr'), 'uniqid' => IpsecSection::str($p2, 'uniqid'),
			'local' => Selectors::cidr(is_array($p2['localid'] ?? null) ? $p2['localid'] : [], false, $mode, $this->host),
			'remote' => Selectors::cidr(is_array($p2['remoteid'] ?? null) ? $p2['remoteid'] : [], false, $mode, $this->host)];
	}

	/**
	 * Status > IPsec Leases rows from the VICI `get-pools` reply with leases (the pinned page parsed `swanctl --list-pools
	 * --leases`): pool name, base, online/offline/size counts and each lease's address, status and identity.
	 * @param array<string,mixed> $pools @return list<array<string,mixed>>
	 */
	public static function leases(array $pools): array {
		$rows = [];
		foreach ($pools as $name => $pool) {
			if (!is_array($pool)) {
				continue;
			}
			$leases = [];
			foreach (is_array($pool['leases'] ?? null) ? $pool['leases'] : [] as $lease) {
				if (is_array($lease)) {
					$leases[] = ['host' => (string)($lease['address'] ?? ''), 'status' => (string)($lease['status'] ?? ''), 'id' => (string)($lease['identity'] ?? '')];
				}
			}
			$rows[] = ['name' => (string)$name, 'base' => (string)($pool['base'] ?? ''), 'online' => (int)($pool['online'] ?? 0),
				'offline' => (int)($pool['offline'] ?? 0), 'size' => (int)($pool['size'] ?? 0), 'leases' => $leases];
		}
		return $rows;
	}

	/** A traffic selector without the NAT part (ipsec_fixup_network()). */
	public static function network(string $network): string {
		if (str_ends_with($network, '|/0')) {
			return substr($network, 0, -3);
		}
		$parts = explode('|', $network);
		return $parts[1] ?? $parts[0];
	}

	/** @return list<string> */
	private static function algorithms(array $sa): array {
		$encr = (string)($sa['encr-alg'] ?? '');
		$size = (string)($sa['encr-keysize'] ?? '');
		return array_values(array_filter([$encr . ($size !== '' ? ' (' . $size . ')' : ''), (string)($sa['integ-alg'] ?? ''),
			(string)($sa['prf-alg'] ?? ''), (string)($sa['dh-group'] ?? ''), (string)($sa['esn'] ?? '')], static fn(string $s): bool => $s !== ''));
	}

	private static function identity(mixed $id, string $empty): string {
		$id = is_string($id) ? $id : '';
		return $id === '' ? $empty : ($id === '%any' ? 'Any identifier' : $id);
	}

	private static function endpoint(mixed $host, mixed $port): string {
		$host = is_string($host) ? $host : '';
		if ($host === '') {
			return 'Unknown';
		}
		$port = is_string($port) ? $port : '';
		return $port === '' ? $host : (str_contains($host, ':') ? '[' . $host . ']' : $host) . ':' . $port;
	}

	/** @return list<string> */
	private static function strings(mixed $list): array {
		return is_array($list) ? array_values(array_filter($list, 'is_string')) : [];
	}
}
