<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use DOMDocument;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Interfaces\WanAddress;
use InvalidArgumentException;

/** The assigned devices and static return gateways referenced by ordinary ingress rules. */
final readonly class IngressLinks {
	/** The OpenVPN rules tab: pf interface group `openvpn`, joined by every ovpnsN/ovpncN device (InstanceSupervisor). */
	public const string OPENVPN = 'openvpn';
	/** The IPsec rules tab (1.2 interface `enc0`): traffic leaving IPsec tunnels in the filter mode "enc", on the enc(4) device. */
	public const string IPSEC = 'enc0';
	/** The PPPoE Server rules tab (1.2 interface `pppoe`): pf interface group `pppoe`, joined by every session interface (`set iface group pppoe`). */
	public const string PPPOE = 'pppoe';
	/** The L2TP VPN rules tab (1.2 interface `l2tp`): pf interface group `l2tp`, joined by every L2TP session interface. */
	public const string L2TP = 'l2tp';
	/** Built-in rule tabs whose pf name is the interface group itself: no assignment, directly connected peers. */
	public const array BUILTIN = [self::OPENVPN, self::IPSEC, self::PPPOE, self::L2TP];

	public static function builtin(mixed $role): bool {
		return is_string($role) && in_array($role, self::BUILTIN, true);
	}

	private function __construct(public array $input) {}

	/** Null is directly connected, a string is the confirmed gateway, false means pass is unavailable. */
	public static function editContext(DOMDocument $doc, ?array $assigned = null): array {
		try {
			$bindings = $assigned ?? InterfaceBinding::selectableBindings($doc);
		} catch (InvalidArgumentException) {
			return [];
		}
		$result = [];
		// A single-interface appliance has no second path a reply could take: its rules need neither reply-to nor a lease.
		$single = ApplianceTopology::of($doc)->single;
		foreach ($bindings as $role => $binding) {
			$link = ['device' => $binding->device];
			foreach (RuleFamily::cases() as $family) {
				try {
					$link[$family->value] = $single ? null : self::gateway($role, $binding, $family);
				} catch (InvalidArgumentException) {
					$link[$family->value] = false;
				}
			}
			if ($role === 'wan' && $link['inet'] === false && self::managedDhcpWan($doc) === $binding->device) {
				$link['lease4'] = true;
			}
			if (in_array($binding->field('ipaddrv6'), ['6rd', '6to4'], true)) {
				// 1.2 grouped the 6rd/6to4 tunnel with its interface (`WAN = { em0 wan_stf }`): IPv6 rules of the role also match on it.
				$link['tunnel'] = \FreeSense\Network\Interfaces\StfTunnel::deviceFor($role);
			}
			$result[$role] = $link;
		}
		return $result;
	}

	/** The saved, uniquely assigned DHCP uplink. Editing never consults native lease state. */
	public static function managedDhcpWan(DOMDocument $doc): ?string {
		if (ApplianceTopology::of($doc)->single) {
			return null;
		}
		try {
			$settings = WanAddress::validatedSettings($doc);
			return $settings !== null && $settings[1] === 'dhcp' ? $settings[0] : null;
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	private static function gateway(string $role, InterfaceBinding $binding, RuleFamily $family): ?string {
		$v4 = $family === RuleFamily::Ipv4;
		$gateway = $binding->field($v4 ? 'upstream4' : 'upstream6');
		$address = $binding->field($v4 ? 'ipaddr' : 'ipaddrv6');
		$other = $binding->field($v4 ? 'gateway' : 'gatewayv6');
		$mode = strtolower(trim($address ?? ''));
		if ($v4 && $role !== 'wan' && $mode === 'dhcp' && $gateway === null && $other === null) {
			// A DHCP LAN or optional interface is directly connected; its replies follow the routing table.
			return null;
		}
		if (!$v4 && $role !== 'wan' && $mode === 'track6' && ($gateway ?? '') === '' && ($other ?? '') === '') {
			// A LAN that tracks the DHCPv6 WAN is directly connected; its return traffic follows the WAN default route.
			return null;
		}
		if (!$v4 && in_array($mode, ['dhcp6', 'slaac', '6rd', '6to4'], true) && ($gateway ?? '') === '' && ($other ?? '') === '') {
			// A dynamic IPv6 uplink: its gateway is the dynamic one (WAN_DHCP6, WAN_6RD, ...) that owns the default route, so replies
			// follow it without a reply-to.
			return null;
		}
		if ($v4 && in_array($mode, ['pppoe', 'pptp', 'l2tp', 'ppp'], true) && ($other ?? '') === '' && ($gateway ?? '') === ''
			&& preg_match('/\A' . $mode . '[0-9]{1,4}\z/', $binding->device) === 1) {
			// A PPP link is point-to-point: its peer is the only next hop, so replies leave on the PPP device without a reviewed
			// gateway (1.2 allowed pass rules on PPP interfaces). The device must be the interface's own PPP device (pppoe0).
			return null;
		}
		if (($other !== null && $other !== '') || in_array($mode, ['dhcp','dhcp6','slaac','pppoe','pptp','l2tp','ppp','6to4','6rd','track6'], true)) {
			throw new InvalidArgumentException('Pass rules require a directly connected link or an explicitly configured static gateway.');
		}
		if ($gateway === null || $gateway === '') {
			return null;
		}
		if ($v4) {
			[$address, $prefix] = $binding->configuredStaticIpv4();
			WanAddress::checkGateway($address, $prefix, $gateway);
			LanAddress::parse("$gateway/$prefix");
			return $gateway;
		}
		if (!IpLiteral::parse(($address ?? '') . '/' . $binding->field('subnetv6'))?->isRoutedHost64()) {
			throw new InvalidArgumentException('An IPv6 return gateway requires a static /64.');
		}
		return StaticIpv6::gatewayFor($address, $gateway);
	}

	public static function choices(DOMDocument $doc): array {
		$context = self::editContext($doc);
		$names = [];
		foreach (InterfaceGroups::catalog($doc) as $group) {
			$names['group:' . $group->id] = $group->name;
		}
		$passes = [];
		foreach (RuleFamily::cases() as $family) {
			$passes[$family->value] = array_keys(array_filter($context, static fn(array $link): bool =>
				$link[$family->value] !== false || ($family === RuleFamily::Ipv4 && isset($link['lease4']))));
			$passes[$family->value] = [...$passes[$family->value], ...array_keys($names)];
		}
		// The 1.2 OpenVPN rules tab: shown while an OpenVPN server or client is configured.
		$openvpn = (new \DOMXPath($doc))->evaluate('count(/*/openvpn/openvpn-server | /*/openvpn/openvpn-client)') > 0 ? [self::OPENVPN] : [];
		// The 1.2 IPsec rules tab: shown while an enabled IPsec phase 1 exists.
		$ipsec = (new \FreeSense\Vpn\Ipsec\IpsecSection($doc))->enabled() ? [self::IPSEC] : [];
		// The 1.2 PPPoE Server and L2TP VPN rules tabs: shown while a PPPoE server or the L2TP server is enabled.
		$query = new \DOMXPath($doc);
		$ppp = [...($query->evaluate("count(/*/pppoes/pppoe[mode='server'])") > 0 ? [self::PPPOE] : []),
			...($query->evaluate("count(/*/l2tp[mode='server'])") > 0 ? [self::L2TP] : [])];
		foreach ($passes as $family => $roles) {
			$passes[$family] = [...$roles, ...$openvpn, ...$ipsec, ...$ppp];
		}
		return ['groupNames' => $names, 'ingressRoles' => [...array_keys($context), ...array_keys($names), ...$openvpn, ...$ipsec, ...$ppp], 'ingressPassRoles' => $passes,
			'dynamicReturnRoles' => isset($context['wan']['lease4']) ? ['wan'] : []];
	}

	private static function needed(array $rules): array {
		$needed = [];
		foreach ($rules as $rule) {
			if (($rule['traffic'] ?? null) === 'floating') {
				foreach (FloatingScope::fromFields($rule)->interfaces as $selector) {
					if (!GroupLinks::validSelector($selector)) {
						$needed[$selector] ??= [];
					}
				}
				continue;
			}
			if (($rule['traffic'] ?? 'transit') !== 'transit') {
				continue;
			}
			$role = $rule['interface'] ?? 'lan';
			// Groups resolve their own members; the OpenVPN tab is the pf interface group every OpenVPN device joins (it may be empty).
			if (is_string($role) && (GroupLinks::validSelector($role) || self::builtin($role))) {
				continue;
			}
			$family = $rule['family'] ?? 'inet';
			if (!is_string($role) || !InterfaceBinding::validRole($role) || !is_string($family) || (RuleFamily::tryFrom($family) === null && $family !== PolicyRule::DUAL)) {
				throw new InvalidArgumentException('Invalid ordinary firewall interface or family.');
			}
			$needed[$role] ??= [];
			if (($rule['action'] ?? null) === 'pass' && !isset($rule['gateway_group']) && !isset($rule['gateway'])) {
				foreach ($family === PolicyRule::DUAL ? ['inet', 'inet6'] : [$family] as $each) {
					$needed[$role][$each] = true;
				}
			}
		}
		return $needed;
	}

	public static function fromContext(array $context, array $rules, bool $allowLease = false): ?self {
		$input = [];
		$needed = self::needed($rules);
		foreach ($needed as $role => $families) {
			$link = $context[$role] ?? null;
			if ($link === null) {
				if ($role === 'lan') {
					// Existing installations can draft default LAN rules before interfaces are assigned.
					continue;
				}
				throw new InvalidArgumentException("The selected $role interface must have an enabled, uniquely assigned device.");
			}
			$record = ['device' => $link['device']];
			if (isset($link['tunnel']) && isset($families['inet6'])) {
				$record['tunnel'] = $link['tunnel'];
			}
			foreach ($families as $family => $_) {
				$gateway = $link[$family];
				if ($allowLease && $role === 'wan' && $family === 'inet' && isset($link['lease4'])) {
					continue;
				}
				if ($gateway === false) {
					throw new InvalidArgumentException("A $role $family pass rule needs a directly connected link or a reviewed static gateway.");
				}
				if ($gateway !== null) {
					$record[$family] = $gateway;
				}
			}
			if ($role !== 'lan' || count($record) > 1) {
				$input[$role] = $record;
			}
		}
		return self::checked($input, $needed);
	}

	/** Validate journal input independently. Ordinary LAN-only generations already record their device. */
	public static function fromInput(array $input, array $rules): ?self {
		return self::checked($input, self::needed($rules));
	}

	private static function checked(array $input, array $needed): ?self {
		$required = $needed;
		unset($required['lan']);
		if (array_diff_key($required, $input) || array_diff_key($input, $needed)) {
			throw new InvalidArgumentException('The confirmed policy must contain its selected ingress roles.');
		}
		$devices = $normalized = [];
		foreach ($input as $role => $record) {
			$device = $record['device'] ?? null;
			$tunnel = $record['tunnel'] ?? null;
			if (!is_array($record) || !is_string($device) || !InterfaceBinding::validDevice($device) || isset($devices[$device])
				|| array_diff_key($record, ['device' => true, 'tunnel' => true] + $needed[$role]) || ($role === 'lan' && count($record) === 1)
				|| ($tunnel !== null && (!isset($needed[$role]['inet6']) || !is_string($tunnel) || $tunnel !== $role . '_stf'))) {
				throw new InvalidArgumentException('Invalid confirmed ingress interface binding.');
			}
			$devices[$device] = true;
			$link = ['device' => $device] + ($tunnel === null ? [] : ['tunnel' => $tunnel]);
			foreach (RuleFamily::cases() as $family) {
				if (!array_key_exists($family->value, $record)) {
					continue;
				}
				$value = $record[$family->value];
				$ip = is_string($value) ? IpLiteral::parse($value) : null;
				$v4 = $family === RuleFamily::Ipv4;
				if ($ip === null || $ip->prefix !== null || $ip->selector() !== $value || $ip->version() !== ($v4 ? 4 : 6)
					|| ($v4 ? !$ip->isIpv4Unicast() : !$ip->isIpv6Gateway())) {
					throw new InvalidArgumentException('Invalid confirmed ingress gateway.');
				}
				$link[$family->value] = $value;
			}
			$normalized[$role] = $link;
		}
		ksort($normalized, SORT_STRING);
		return $normalized === [] ? null : new self($normalized);
	}

	/** Other features in a generation may share only the very same logical assignment. */
	public function requirePolicyLinks(?string $lan, ?string $wan, ?MulticastLinks $multicast, ?BroadcastLinks $broadcast): void {
		$owners = [];
		foreach ($this->input as $role => $link) {
			$device = $link['device'];
			if (($role === 'lan') !== ($device === $lan) || ($wan !== null && (($role === 'wan') !== ($device === $wan)))) {
				throw new InvalidArgumentException('The confirmed ingress binding conflicts with a firewall interface.');
			}
			$owners[$device] = $role;
		}
		foreach ([$multicast, $broadcast] as $local) {
			foreach ($local?->input ?? [] as $role => $link) {
				$device = $link['device'];
				if ((isset($owners[$device]) && $owners[$device] !== $role)
					|| (isset($this->input[$role]) && $this->input[$role]['device'] !== $device)) {
					throw new InvalidArgumentException('The confirmed ingress and local rules disagree about a device.');
				}
			}
		}
	}

	public function requireDevices(array $devices, ?\Closure $requirePreparedTunnel = null, ?string $withdrawnDhcpDevice = null): void {
		foreach ($this->input as $role => $link) {
			$device = $link['device'];
			if ($role === 'wan' && $device === $withdrawnDhcpDevice) {
				// The immutable closed variant must take effect even after this WAN disappears.
				continue;
			}
			$flags = $devices[$device]['flags'] ?? null;
			if (preg_match('/\A(?:pppoe|pptp|l2tp|ppp)[0-9]{1,4}\z/', $device) === 1 && !in_array('UP', $flags ?? [], true)) {
				// mpd5 creates the PPP device only while the link is up; pf keeps rules on an absent interface and applies them when it appears.
				continue;
			}
			if ($requirePreparedTunnel !== null && $device === 'tun_wg0' && str_starts_with($role, 'opt') && is_array($flags)
				&& !in_array('UP', $flags, true) && !in_array('LOOPBACK', $flags, true)) {
				$requirePreparedTunnel();
				continue;
			}
			// An assigned OpenVPN device exists only while its instance runs; pf keeps rules on an absent interface (as 1.2 loaded them).
			if (str_starts_with($role, 'opt') && preg_match('/\A(?:ovpn[cs][1-9][0-9]{0,4}|ipsec[1-9][0-9]{0,4})\z/', $device) === 1) {
				continue;
			}
			InterfaceBinding::requireLinkFlags($devices, $link['device']);
		}
	}
}
