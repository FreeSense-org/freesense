<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\Selectors;
use InvalidArgumentException;

/**
 * The firewall parts of the stored IPsec tunnels, compiled into the confirmed policy by the shared engine (pinned
 * filter_generate_ipsec_rules(), the "IPsec internal host to host" pass, filter_nat_rules_generate() IPsec NAT and the
 * mobile pool in automatic outbound NAT):
 *  - per enabled phase 1 (not gw_duplicates): IKE and NAT-T in from the peer on its interface, ESP/AH when a phase 2 uses
 *    it, and the matching outbound passes to a fixed peer (unless "Disable all auto-added VPN rules" is set);
 *  - enc0: pass out keep state (the operator's IPsec tab rules are ordinary rules on the `enc0` role, IngressLinks::IPSEC);
 *  - nat/binat on enc0 for phase 2 NAT/BINAT translation;
 *  - mobile client pools translated to the WAN address when outbound NAT is automatic or hybrid.
 * A phase 1 whose peer is a host name gets its permits from any source: the confirmed policy does not depend on a DNS answer.
 * Pure: the input array is the journaled form, render() the PF text.
 */
final readonly class IpsecPolicy {
	public const int MAX_RULES = 512;

	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$ipsec = new IpsecSection($doc);
		if (!$ipsec->enabled()) {
			return null;
		}
		$xpath = new DOMXPath($doc);
		$devices = InterfaceBinding::diagnosticAssignments($doc);
		$endpoints = new \FreeSense\Vpn\Ipsec\IpsecEndpoints($doc);
		$auto = (int)$xpath->evaluate('count(/*/system/disablevpnrules)') === 0;
		$natT = $ipsec->text('port_nat_t') !== '' ? $ipsec->text('port_nat_t') : '4500';
		$ike = $ipsec->text('port') !== '' ? $ipsec->text('port') : '500';
		$peers = [];
		foreach ($ipsec->phase1() as $p1) {
			if (!$auto || IpsecSection::flag($p1, 'disabled') || IpsecSection::flag($p1, 'gw_duplicates')) {
				continue;
			}
			// A virtual IP endpoint carries its traffic on its interface; a gateway group on whichever member is live, so every member
			// interface gets the permits and a failover needs no firewall change.
			$memberDevices = array_values(array_filter(array_map(static fn(string $r): ?string => $devices[$r] ?? null,
				$endpoints->roles(IpsecSection::str($p1, 'interface') ?: 'wan'))));
			if ($memberDevices === []) {
				continue;
			}
			$gateway = IpsecSection::str($p1, 'remote-gateway');
			$mobile = IpsecSection::flag($p1, 'mobile');
			$fixed = !$mobile && filter_var($gateway, FILTER_VALIDATE_IP) !== false && !in_array($gateway, ['0.0.0.0', '::'], true);
			$protocols = [];
			foreach ($ipsec->phase2Of(IpsecSection::str($p1, 'ikeid')) as $p2) {
				$protocols[IpsecSection::str($p2, 'protocol')] = true;
			}
			foreach ($memberDevices as $index => $device) {
				// Outbound passes once per peer: pf picks the egress interface from routing.
				$peers[] = ['device' => $device, 'peer' => $fixed ? $gateway : 'any', 'out' => $fixed && $index === 0,
					'ike_out' => IpsecSection::flag($p1, 'ikeport') ? IpsecSection::str($p1, 'ikeport') : '500',
					'natt_out' => IpsecSection::flag($p1, 'nattport') ? IpsecSection::str($p1, 'nattport') : '4500',
					'esp' => isset($protocols['esp']), 'ah' => isset($protocols['ah']), 'label' => substr(IpsecSection::str($p1, 'descr') ?: $gateway ?: 'mobile', 0, 35)];
			}
		}
		$nat = [];
		foreach ($ipsec->phase2() as $p2) {
			$p1 = $ipsec->phase1ById(IpsecSection::str($p2, 'ikeid'));
			if ($p1 === null || IpsecSection::flag($p1, 'disabled') || IpsecSection::flag($p2, 'disabled') || IpsecSection::str($p2, 'mode') === 'transport'
				|| !is_array($p2['natlocalid'] ?? null)) {
				continue;
			}
			$local = self::selector($p2['localid'] ?? [], $doc);
			$natLocal = self::selector($p2['natlocalid'], $doc);
			$remote = IpsecSection::flag($p2, 'mobile')
				? (IpsecSection::str($ipsec->client(), 'pool_address') !== ''
					? IpsecSection::str($ipsec->client(), 'pool_address') . '/' . IpsecSection::str($ipsec->client(), 'pool_netbits') : '')
				: self::selector($p2['remoteid'] ?? [], $doc);
			if ($local === '' || $natLocal === '' || $remote === '' || $local === '0.0.0.0/0' || $natLocal === '0.0.0.0/0') {
				continue;
			}
			$type = (filter_var($natLocal, FILTER_VALIDATE_IP) !== false && filter_var($local, FILTER_VALIDATE_IP) === false)
				|| (explode('/', $natLocal)[1] ?? '32') !== (explode('/', $local)[1] ?? '32') ? 'nat' : 'binat';
			$nat[] = ['type' => $type, 'local' => $local, 'remote' => $remote === '0.0.0.0/0' ? 'any' : $remote, 'translated' => $natLocal];
		}
		$pools = [];
		$client = $ipsec->client();
		if ($ipsec->clientEnabled() && IpsecSection::str($client, 'pool_address') !== '' && in_array(self::outboundMode($xpath), ['automatic', 'hybrid'], true)) {
			$pool = IpsecSection::str($client, 'pool_address') . '/' . IpsecSection::str($client, 'pool_netbits');
			if (Selectors::isSubnet($pool) && isset($devices['wan'])) {
				$pools[] = ['device' => $devices['wan'], 'network' => $pool];
			}
		}
		return self::fromInput(['ike' => $ike, 'natt' => $natT, 'peers' => $peers, 'nat' => $nat, 'pools' => $pools]
			+ (self::needsFloatingStates($ipsec, $xpath) ? ['floating' => true] : []));
	}

	/**
	 * 1.2 uses floating states for the IPsec tab rules when VTI or transport tunnels exist, the filter mode is "enc", the
	 * global policy is interface bound and "Disable state-policy override for IPsec rules" is not set (upstream #15430).
	 */
	private static function needsFloatingStates(IpsecSection $ipsec, DOMXPath $xpath): bool {
		if ($xpath->evaluate('boolean(/*/system/disable_auto_floating_states)') || $xpath->evaluate('string(/*/system/statepolicy)') === 'floating'
			|| !in_array($xpath->evaluate('string(/*/ipsec/filtermode)'), ['', 'enc'], true)) {
			return false;
		}
		foreach ($ipsec->phase2() as $p2) {
			$p1 = $ipsec->phase1ById(IpsecSection::str($p2, 'ikeid'));
			if ($p1 !== null && !IpsecSection::flag($p1, 'disabled') && !IpsecSection::flag($p2, 'disabled')
				&& in_array(IpsecSection::str($p2, 'mode'), ['transport', 'vti'], true)) {
				return true;
			}
		}
		return false;
	}

	public function floatingStates(): bool {
		return isset($this->input['floating']);
	}

	private static function outboundMode(DOMXPath $xpath): string {
		$mode = trim($xpath->evaluate('string(/*/nat/outbound/mode)'));
		return $mode === '' ? 'automatic' : ($mode === 'advanced' ? 'manual' : $mode);
	}

	private static function selector(mixed $id, DOMDocument $doc): string {
		if (!is_array($id)) {
			return '';
		}
		$type = IpsecSection::str($id, 'type');
		if (in_array($type, ['address', 'network', 'none', 'mobile'], true)) {
			return Selectors::cidr($id, true, '', new \FreeSense\Vpn\Ipsec\NativeIpsecHost($doc, \FreeSense\Network\Interfaces\InterfaceSnapshot::fromRows([])));
		}
		// An interface subnet: its configured network (the policy does not depend on the live address).
		$binding = InterfaceBinding::selectableBindings($doc)[$type] ?? null;
		return $binding === null ? '' : $binding->configuredIpv4Network();
	}

	public static function fromInput(mixed $value): self {
		if (!is_array($value) || (array_keys($value) !== ['ike', 'natt', 'peers', 'nat', 'pools']
			&& (array_keys($value) !== ['ike', 'natt', 'peers', 'nat', 'pools', 'floating'] || $value['floating'] !== true))) {
			throw new InvalidArgumentException('Invalid confirmed IPsec firewall input.');
		}
		$port = static fn(mixed $p): bool => is_string($p) && ctype_digit($p) && (int)$p >= 1 && (int)$p <= 65535;
		$host = static fn(mixed $h): bool => $h === 'any' || (is_string($h) && (filter_var($h, FILTER_VALIDATE_IP) !== false || Selectors::isSubnet($h)));
		if (!$port($value['ike']) || !$port($value['natt']) || !is_array($value['peers']) || !is_array($value['nat']) || !is_array($value['pools'])
			|| count($value['peers']) + count($value['nat']) > self::MAX_RULES) {
			throw new InvalidArgumentException('Invalid confirmed IPsec firewall input.');
		}
		foreach ($value['peers'] as $peer) {
			if (!is_array($peer) || !InterfaceBinding::validDevice((string)($peer['device'] ?? '')) || !$host($peer['peer'] ?? null) || !is_bool($peer['out'] ?? null)
				|| !$port($peer['ike_out'] ?? null) || !$port($peer['natt_out'] ?? null) || !is_bool($peer['esp'] ?? null) || !is_bool($peer['ah'] ?? null)
				|| !is_string($peer['label'] ?? null) || preg_match('/["\\\\\x00-\x1f]/', $peer['label']) === 1) {
				throw new InvalidArgumentException('Invalid confirmed IPsec peer permit.');
			}
		}
		foreach ($value['nat'] as $nat) {
			if (!is_array($nat) || !in_array($nat['type'] ?? null, ['nat', 'binat'], true) || !$host($nat['local'] ?? null)
				|| !$host($nat['remote'] ?? null) || !$host($nat['translated'] ?? null)) {
				throw new InvalidArgumentException('Invalid confirmed IPsec translation.');
			}
		}
		foreach ($value['pools'] as $pool) {
			if (!is_array($pool) || !InterfaceBinding::validDevice((string)($pool['device'] ?? '')) || !Selectors::isSubnet((string)($pool['network'] ?? ''))) {
				throw new InvalidArgumentException('Invalid confirmed IPsec mobile pool translation.');
			}
		}
		return new self($value);
	}

	/** Translation lines (nat/binat on enc0, mobile pool outbound NAT). */
	public function translation(): string {
		$lines = [];
		foreach ($this->input['nat'] as $nat) {
			$lines[] = "{$nat['type']} on enc0 from {$nat['local']} to {$nat['remote']} -> {$nat['translated']}";
		}
		foreach ($this->input['pools'] as $pool) {
			$lines[] = "nat on {$pool['device']} inet from {$pool['network']} to any -> ({$pool['device']}:0)";
		}
		return $lines === [] ? '' : implode("\n", $lines) . "\n";
	}

	/** The pinned "IPsec internal host to host" pass. It precedes the user rules, so a floating block on enc0 wins over it. */
	public function internalPass(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		return "pass out{$logging->passModifier()} on enc0 all keep state label \"IPsec internal host to host\"\n";
	}

	/** The IKE, ESP and AH permits, appended after the ordinary rules: the pinned order (they follow the user rules there too). */
	public function filter(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		$log = $logging->passModifier();
		$lines = [];
		foreach ($this->input['peers'] as $peer) {
			['device' => $if, 'peer' => $peerAddress] = $peer;
			$prefix = 'IPsec: ' . $peer['label'] . ' - ';
			if ($peer['out']) {
				$lines[] = "pass out$log proto udp from (self) to $peerAddress port = {$peer['ike_out']} keep state label \"{$prefix}outbound isakmp\"";
			}
			$lines[] = "pass in$log on $if proto udp from $peerAddress to (self) port = {$this->input['ike']} keep state label \"{$prefix}inbound isakmp\"";
			if ($peer['out']) {
				$lines[] = "pass out$log proto udp from (self) to $peerAddress port = {$peer['natt_out']} keep state label \"{$prefix}outbound nat-t\"";
			}
			$lines[] = "pass in$log on $if proto udp from $peerAddress to (self) port = {$this->input['natt']} keep state label \"{$prefix}inbound nat-t\"";
			foreach (['esp', 'ah'] as $proto) {
				if (!$peer[$proto]) {
					continue;
				}
				if ($peer['out']) {
					$lines[] = "pass out$log proto $proto from (self) to $peerAddress keep state label \"{$prefix}outbound $proto proto\"";
				}
				$lines[] = "pass in$log on $if proto $proto from $peerAddress to (self) keep state label \"{$prefix}inbound $proto proto\"";
			}
		}
		return $lines === [] ? '' : implode("\n", $lines) . "\n";
	}
}
