<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * The first pass over the enabled phase 1 entries (pinned ipsec_setup_gwifs()): local devices for interfaces_use, the
 * aggressive-mode PSK flag, the mobile authentication method, remote gateway resolution (the `rgmap`), host names for the
 * DNS watcher, keep-alive ping hosts and the phase 1 entries that carry a VTI phase 2. Pure apart from the host facts.
 */
final readonly class GatewayScan {
	/** @var list<string> */
	public array $devices;
	public bool $aggressivePsk;
	public string $mobileAuth;
	/** @var array<string,string> stored remote gateway => resolved address */
	public array $remoteGateways;
	/** @var list<string> */
	public array $hostnames;
	/** @var list<array{source:string,target:string}> */
	public array $pingHosts;
	/** @var list<string> ikeids with a VTI phase 2 */
	public array $vtiPhase1;
	/** @var list<string> */
	public array $log;

	public function __construct(IpsecSection $ipsec, IpsecHost $host) {
		$devices = $hostnames = $pingHosts = $vti = $log = [];
		$rgmap = [];
		$aggressive = false;
		$mobileAuth = '';
		foreach ($ipsec->phase1() as $p1) {
			if (IpsecSection::flag($p1, 'disabled')) {
				continue;
			}
			$interface = IpsecSection::str($p1, 'interface') ?: 'wan';
			$device = $host->device($interface);
			if ($device !== '') {
				$devices[] = $device;
			}
			$method = IpsecSection::str($p1, 'authentication_method');
			if (IpsecSection::str($p1, 'mode') === 'aggressive' && in_array($method, ['pre_shared_key', 'xauth_psk_server'], true)) {
				$aggressive = true;
			}
			$local = explode(',', self::localAddresses($p1, $host))[0];
			if (filter_var($local, FILTER_VALIDATE_IP) === false) {
				$log[] = sprintf('Could not find phase 1 source for connection %s. Omitting from configuration file.', IpsecSection::str($p1, 'descr'));
				continue;
			}
			if (IpsecSection::flag($p1, 'mobile')) {
				$mobileAuth = $method;
				continue;
			}
			$stored = IpsecSection::str($p1, 'remote-gateway');
			$rg = $stored;
			if (filter_var($rg, FILTER_VALIDATE_IP) === false) {
				$hostnames[] = $rg;
				$rg = $host->resolve($rg, IpsecSection::str($p1, 'protocol') ?: 'inet');
				if (filter_var($rg, FILTER_VALIDATE_IP) === false) {
					continue;
				}
			}
			if (!IpsecSection::flag($p1, 'gw_duplicates') && in_array($rg, $rgmap, true)) {
				$log[] = sprintf('The remote gateway %s already exists on another phase 1 entry', $rg);
				continue;
			}
			$rgmap[$stored] = $rg;
			$hasVti = false;
			foreach ($ipsec->phase2Of(IpsecSection::str($p1, 'ikeid')) as $p2) {
				if (IpsecSection::str($p2, 'mode') === 'vti') {
					$hasVti = true;
				}
				if (IpsecSection::flag($p2, 'disabled')) {
					continue;
				}
				$ping = IpsecSection::str($p2, 'pinghost');
				if (filter_var($ping, FILTER_VALIDATE_IP) !== false) {
					$source = self::pingSource($p2, $ping, $host);
					if ($source !== '') {
						$pingHosts[] = ['source' => $source, 'target' => $ping];
					}
				}
			}
			if ($hasVti) {
				$vti[] = IpsecSection::str($p1, 'ikeid');
			}
		}
		$this->devices = array_values(array_unique($devices));
		$this->aggressivePsk = $aggressive;
		$this->mobileAuth = $mobileAuth;
		$this->remoteGateways = $rgmap;
		$this->hostnames = array_values(array_unique($hostnames));
		$this->pingHosts = $pingHosts;
		$this->vtiPhase1 = $vti;
		$this->log = $log;
	}

	/** Comma-separated local addresses of a phase 1 for its protocol (ipsec_get_phase1_src()). @param array<string,mixed> $p1 */
	public static function localAddresses(array $p1, IpsecHost $host): string {
		$interface = IpsecSection::str($p1, 'interface') ?: 'wan';
		$protocol = IpsecSection::str($p1, 'protocol');
		$addresses = [];
		if (in_array($protocol, ['inet', 'both'], true)) {
			$addresses[] = $host->address($interface, 'inet');
		}
		if (in_array($protocol, ['inet6', 'both'], true)) {
			$addresses[] = $host->address($interface, 'inet6');
		}
		return implode(',', array_filter($addresses, static fn(string $a): bool => $a !== ''));
	}

	/** The local address inside the phase 2 local network used as ping source, or ''. @param array<string,mixed> $p2 */
	private static function pingSource(array $p2, string $target, IpsecHost $host): string {
		$local = Selectors::cidr(is_array($p2['localid'] ?? null) ? $p2['localid'] : [], true, IpsecSection::str($p2, 'mode'), $host);
		$family = filter_var($target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 'inet6' : 'inet';
		foreach ($host->interfaces() as $interface) {
			$address = $host->address($interface, $family);
			if ($address !== '' && (($family === 'inet' && $local === '0.0.0.0/0') || Selectors::contains($local, $address))) {
				return $address;
			}
		}
		return '';
	}
}
