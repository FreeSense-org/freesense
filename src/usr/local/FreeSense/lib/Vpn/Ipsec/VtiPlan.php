<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * The if_ipsec(4) VTI devices the enabled tunnels need (pinned interface_ipsec_vti_configure()): IKEv1 and split IKEv2
 * get one `ipsec<reqid>` per VTI phase 2, plain IKEv2 one device per phase 1 named after its first phase 2 with further
 * addresses as aliases. Each device carries the outer tunnel endpoints and the reqid offset by Catalog::REQID_BASE.
 * Pure; VtiInterfaces applies it.
 */
final readonly class VtiPlan {
	/** @var list<array{device:string,reqid:int,family:string,local:string,remote:string,addresses:list<array{family:string,local:string,peer:string,alias:bool}>,descr:string}> */
	public array $devices;

	public function __construct(IpsecSection $ipsec, GatewayScan $scan, IpsecHost $host) {
		$devices = [];
		foreach ($ipsec->phase1() as $p1) {
			$ikeid = IpsecSection::str($p1, 'ikeid');
			if (IpsecSection::flag($p1, 'disabled') || !in_array($ikeid, $scan->vtiPhase1, true)) {
				continue;
			}
			$vti = self::children($ipsec, $p1, $host);
			$left = explode(',', GatewayScan::localAddresses($p1, $host))[0];
			$right = $scan->remoteGateways[IpsecSection::str($p1, 'remote-gateway')] ?? '';
			if ($vti === [] || $left === '' || $right === '') {
				continue;
			}
			$family = str_contains($left, ':') ? 'inet6' : 'inet';
			$groups = [];
			if (!IpsecSection::flag($p1, 'mobile') && (IpsecSection::str($p1, 'iketype') === 'ikev1' || IpsecSection::flag($p1, 'splitconn'))) {
				foreach ($vti as $child) {
					$groups[] = ['device' => 'ipsec' . $child['reqid'], 'reqid' => (int)$child['reqid'], 'children' => [$child],
						'descr' => IpsecSection::str($p1, 'descr') . ' / ' . $child['descr']];
				}
			} else {
				$groups[] = ['device' => SwanctlWriter::vtiDevice($ipsec, $p1), 'reqid' => (int)$vti[0]['reqid'], 'children' => $vti, 'descr' => IpsecSection::str($p1, 'descr')];
			}
			foreach ($groups as $group) {
				$addresses = [];
				$seen = ['inet' => false, 'inet6' => false];
				foreach ($group['children'] as $child) {
					$v6 = str_contains($child['left'], ':');
					$fam = $v6 ? 'inet6' : 'inet';
					$addresses[] = ['family' => $fam, 'local' => $child['left'], 'peer' => $v6 ? '' : explode('/', $child['right'], 2)[0], 'alias' => $seen[$fam]];
					$seen[$fam] = true;
				}
				$devices[] = ['device' => $group['device'], 'reqid' => Catalog::REQID_BASE + $group['reqid'], 'family' => $family,
					'local' => $left, 'remote' => $right, 'addresses' => $addresses, 'descr' => $group['descr']];
			}
		}
		$this->devices = $devices;
	}

	/** @param array<string,mixed> $p1 @return list<array{left:string,right:string,descr:string,reqid:string}> */
	public static function children(IpsecSection $ipsec, array $p1, IpsecHost $host): array {
		$out = [];
		foreach ($ipsec->phase2Of(IpsecSection::str($p1, 'ikeid')) as $p2) {
			if (IpsecSection::str($p2, 'mode') !== 'vti' || IpsecSection::flag($p2, 'disabled')) {
				continue;
			}
			$out[] = ['left' => Selectors::cidr(is_array($p2['localid'] ?? null) ? $p2['localid'] : [], true, 'vti', $host),
				'right' => Selectors::cidr(is_array($p2['remoteid'] ?? null) ? $p2['remoteid'] : [], false, 'vti', $host),
				'descr' => IpsecSection::str($p2, 'descr'), 'reqid' => IpsecSection::str($p2, 'reqid')];
		}
		return $out;
	}

	/**
	 * The VTI devices an operator can assign (Interfaces > Assignments): device => label. Disabled phase 1 and phase 2
	 * entries are not offered (1.2 interface_ipsec_vti_list_all() skipped them).
	 * @return array<string,string>
	 */
	public static function assignable(IpsecSection $ipsec, IpsecHost $host): array {
		$list = [];
		foreach ($ipsec->phase1() as $p1) {
			if (IpsecSection::flag($p1, 'disabled')) {
				continue;
			}
			$vti = self::children($ipsec, $p1, $host);
			if ($vti === []) {
				continue;
			}
			if (!IpsecSection::flag($p1, 'mobile') && (IpsecSection::str($p1, 'iketype') === 'ikev1' || IpsecSection::flag($p1, 'splitconn'))) {
				foreach ($vti as $child) {
					$list['ipsec' . $child['reqid']] = 'IPsec VTI: ' . IpsecSection::str($p1, 'descr') . ' / ' . $child['descr'];
				}
			} else {
				$list[SwanctlWriter::vtiDevice($ipsec, $p1)] = 'IPsec VTI: ' . IpsecSection::str($p1, 'descr');
			}
		}
		return $list;
	}
}
