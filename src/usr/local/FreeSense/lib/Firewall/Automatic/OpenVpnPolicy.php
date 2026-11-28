<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Nat\OutboundNat;
use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Vpn\OpenVpn\ConfigWriter;
use FreeSense\Vpn\OpenVpn\InstanceContext;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\TunnelMath;
use InvalidArgumentException;

/**
 * The OpenVPN parts of the confirmed policy:
 *  - automatic and hybrid outbound NAT (pinned filter_nat_rules_automatic_tonathosts()): the IPv4 tunnel networks of enabled
 *    servers, clients and client specific overrides are translated to the WAN address, like the LAN;
 *  - `anchor "openvpn/*"` (pinned PFCONFIG_RADIUS_OPENVPN) at the start of the filter rules while a user-auth server has a RADIUS
 *    backend: the per-user Cisco ACL rules of connected clients are loaded into `openvpn/<device>_<user>_<port>`;
 *  - `negate`: the networks reached through any VPN (VpnNetworks: IPsec, OpenVPN, PPPoE server), exempted from policy routing.
 *    Kept here so one journaled VPN input carries every VPN part of the policy.
 * Pure: the input array is the journaled form, translation() and filter() the PF text. Absent when neither applies.
 */
final readonly class OpenVpnPolicy {
	public const int MAX_NETWORKS = 256;

	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$input = [];
		$section = new OpenVpnSection($doc);
		$device = InterfaceBinding::diagnosticAssignments($doc)['wan'] ?? null;
		if (in_array(OutboundNat::mode($doc), ['automatic', 'hybrid'], true) && is_string($device) && InterfaceBinding::validDevice($device)) {
			$writer = new ConfigWriter();
			$networks = [];
			foreach ([...$section->entries('server'), ...$section->entries('client'), ...$section->entries('csc')] as $entry) {
				if ($entry->disabled() || $entry->value('tunnel_network') === '') {
					continue;
				}
				[$ip, $prefix] = $writer->tunnel($entry->value('tunnel_network'), new InstanceContext('nat'));
				if ($ip !== '' && TunnelMath::isSubnet($ip . '/' . $prefix, 4)) {
					$networks[TunnelMath::network($ip, $prefix) . '/' . $prefix] = true;
				}
			}
			if ($networks !== []) {
				$input = ['device' => $device, 'networks' => array_slice(array_keys($networks), 0, self::MAX_NETWORKS)];
			}
		}
		$radius = [];
		foreach ((new DOMXPath($doc))->query('/*/system/authserver[type="radius"]/name') ?: [] as $name) {
			$radius[trim($name->textContent)] = true;
		}
		foreach ($section->entries('server') as $server) {
			if (!$server->disabled() && in_array($server->value('mode'), ['server_user', 'server_tls_user'], true)
				&& array_intersect_key(array_flip(explode(',', $server->value('authmode'))), $radius) !== []) {
				$input['anchor'] = true;
				break;
			}
		}
		$negate = VpnNetworks::fromDocument($doc);
		if ($negate !== []) {
			$input['negate'] = $negate;
		}
		return $input === [] ? null : self::fromInput($input);
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || $input === [] || array_diff(array_keys($input), ['device', 'networks', 'anchor', 'negate']) !== []
			|| (array_key_exists('anchor', $input) && $input['anchor'] !== true)
			|| (array_key_exists('device', $input) !== array_key_exists('networks', $input))) {
			throw new InvalidArgumentException('Invalid saved OpenVPN policy.');
		}
		if (array_key_exists('networks', $input)) {
			if (!is_string($input['device']) || !InterfaceBinding::validDevice($input['device']) || !is_array($input['networks'])
				|| !array_is_list($input['networks']) || $input['networks'] === [] || count($input['networks']) > self::MAX_NETWORKS) {
				throw new InvalidArgumentException('Invalid saved OpenVPN outbound NAT.');
			}
			foreach ($input['networks'] as $network) {
				if (!is_string($network) || !TunnelMath::isSubnet($network, 4) || TunnelMath::fix($network) !== $network) {
					throw new InvalidArgumentException('Invalid saved OpenVPN tunnel network.');
				}
			}
		}
		if (array_key_exists('negate', $input)) {
			if (!is_array($input['negate']) || !array_is_list($input['negate']) || $input['negate'] === [] || count($input['negate']) > VpnNetworks::MAX) {
				throw new InvalidArgumentException('Invalid saved VPN networks.');
			}
			foreach ($input['negate'] as $network) {
				if (!is_string($network) || !TunnelMath::isSubnet($network) || TunnelMath::fix($network) !== $network) {
					throw new InvalidArgumentException('Invalid saved VPN network.');
				}
			}
		}
		return new self($input);
	}

	/** @return list<string> the VPN networks of one family (`inet` or `inet6`) a policy-routed rule exempts */
	public function negate(string $family): array {
		return array_values(array_filter($this->input['negate'] ?? [], static fn(string $network): bool => str_contains($network, ':') === ($family === 'inet6')));
	}

	public function translation(): string {
		$text = '';
		foreach ($this->input['networks'] ?? [] as $network) {
			$device = $this->input['device'];
			$text .= "nat on $device inet from $network to any -> ($device) port 1024:65535\n";
		}
		return $text;
	}

	/** The per-user rule anchor of RADIUS-authenticated OpenVPN clients, evaluated before the configured rules. */
	public function filter(): string {
		return ($this->input['anchor'] ?? false) ? "anchor \"openvpn/*\"\n" : '';
	}
}
