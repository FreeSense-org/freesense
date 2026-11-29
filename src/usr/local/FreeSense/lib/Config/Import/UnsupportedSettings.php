<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;

/** Name every populated 1.2 section that has no converter, entry by entry, in the words the operator knows. */
final class UnsupportedSettings {
	/** Presentation and bookkeeping that changes nothing about what the appliance does. */
	private const array COSMETIC = ['widgets' => 'Dashboard layout', 'wizardtemp' => 'Setup wizard leftovers', 'theme' => 'Theme',
		'schedules' => 'Schedules (rules that use one are listed separately)', 'created' => 'Bookkeeping', 'updated' => 'Bookkeeping',
		'sshdata' => 'The Secure Shell host keys (clients will see a new host key)', 'rrddata' => 'Graph history', 'ezshaper' => 'Shaper wizard answers'];

	private const array NAMES = ['vlans' => 'VLAN', 'qinqs' => 'QinQ VLAN', 'bridges' => 'Bridge', 'laggs' => 'Link aggregation',
		'gifs' => 'GIF tunnel', 'gres' => 'GRE tunnel', 'vxlans' => 'VXLAN tunnel', 'wireless' => 'Wireless interface',
		'virtualip' => 'Virtual IP', 'shaper' => 'Traffic shaper queue', 'dnshaper' => 'Limiter', 'dyndnses' => 'Dynamic DNS client',
		'dnsupdates' => 'DNS update (RFC 2136) client', 'checkipservices' => 'Check IP service', 'captiveportal' => 'Captive Portal zone',
		'voucher' => 'Captive Portal voucher roll', 'dnsmasq' => 'DNS Forwarder', 'snmpd' => 'SNMP agent', 'igmpproxy' => 'IGMP proxy',
		'wol' => 'Wake-on-LAN entry', 'proxyarp' => 'Proxy ARP', 'load_balancer' => 'Load balancer', 'pptpd' => 'PPTP server',
		'wireguard' => 'WireGuard', 'diag' => 'IPv6 NAT diagnostics option'];

	/** Sections 1.2 fills with defaults: they act only through the element named here. */
	private const array ACTS_THROUGH = ['load_balancer' => 'virtual_server', 'diag' => 'ipv6nat/ipaddr', 'pptpd' => 'mode', 'l7shaper' => 'container/name'];

	/** Daemon sections that only act when their enable element is present. */
	private const array SERVICES = ['dnsmasq', 'snmpd'];

	private const array LABELS = ['name', 'descr', 'ifname', 'zone', 'vlanif', 'laggif', 'bridgeif', 'greif', 'gifif', 'if', 'host', 'subnet'];

	public static function describe(ImportContext $context, DOMElement $section): void {
		$name = $section->tagName;
		if (!ImportContext::populated($section)) {
			return;
		}
		if (isset(self::COSMETIC[$name])) {
			$context->note(self::COSMETIC[$name] . ' is not carried over.');
			return;
		}
		$label = self::NAMES[$name] ?? "Section \"$name\"";
		if (isset(self::ACTS_THROUGH[$name])) {
			$acts = ImportContext::text($section, self::ACTS_THROUGH[$name]);
			if ($acts === '' || $acts === 'off') {
				$context->note("Unused $label settings are not carried over.");
				return;
			}
		}
		if ($name === 'captiveportal') {
			foreach (ImportContext::children($section) as $zone) {
				if (ImportContext::has($zone, 'enable')) {
					$context->lost(ImportContext::ACCESS, "$label " . self::label($zone, 1) . ' does not exist in 2.0: its clients would get access without signing in. '
						. 'In 1.2, disable the zone.');
				} elseif (ImportContext::populated($zone)) {
					$context->note('Disabled Captive Portal zones are not carried over.');
				}
			}
			return;
		}
		if (in_array($name, self::SERVICES, true)) {
			if (ImportContext::has($section, 'enable')) {
				$context->unsupported("$label: the service is enabled in 1.2 and does not exist in 2.0.");
			} else {
				$context->note("$label settings of a disabled service are not carried over.");
			}
			return;
		}
		$entries = array_values(array_filter(ImportContext::children($section), ImportContext::populated(...)));
		// A section holding plain values only is one item, not one per value.
		if ($entries === [] || !array_any($entries, static fn(DOMElement $entry): bool => ImportContext::children($entry) !== [])) {
			$context->unsupported("$label: these settings are not available in 2.0.");
			return;
		}
		foreach ($entries as $number => $entry) {
			$context->unsupported("$label " . self::label($entry, $number + 1) . ' is not applied by 2.0.');
		}
	}

	private static function label(DOMElement $entry, int $number): string {
		$parts = [];
		foreach (self::LABELS as $field) {
			$value = ImportContext::text($entry, $field);
			if ($value !== '' && count($parts) < 3) {
				$parts[] = ImportContext::plain($value, 60);
			}
		}
		return $parts === [] ? "entry $number" : '"' . implode(', ', $parts) . '"';
	}
}
