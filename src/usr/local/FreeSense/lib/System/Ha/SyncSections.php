<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/**
 * The allowlist of configuration the high availability sync may send or accept: one entry per pinned `synchronize*`
 * element of `hasync`. Nothing outside these parts is ever read from or written to a peer. What stays per node inside a
 * part is listed in {@see NodeLocalSettings}.
 */
final readonly class SyncSections {
	/** The switches whose parts the firewall policy enforces: the receiver activates them together. */
	public const array FIREWALL = ['synchronizerules', 'synchronizeschedules', 'synchronizealiases', 'synchronizenat',
		'synchronizetrafficshaper', 'synchronizetrafficshaperlimiter'];

	/** @param array<string,SyncSection> $sections keyed by the pinned element name */
	private function __construct(private array $sections) {}

	public static function standard(): self {
		$list = [
			new SyncSection('synchronizeusers', 'Users and Groups', 'User manager users and groups',
				[['system', 'user'], ['system', 'group'], ['system', 'nextuid'], ['system', 'nextgid']]),
			new SyncSection('synchronizeauthservers', 'Authentication servers', 'Authentication servers (for example LDAP, RADIUS)', [['system', 'authserver']]),
			new SyncSection('synchronizecerts', 'Certificates', 'Certificate authorities, certificates and revocation lists', [['', 'ca'], ['', 'cert'], ['', 'crl']]),
			// The 2.0 rules are `firewall`; `filter` keeps the static route bypass, and rules name interface groups and schedules by identity.
			new SyncSection('synchronizerules', 'Firewall rules', 'Firewall rules',
				[['', 'firewall'], ['', 'filter'], ['', 'interface_groups'], ['', 'schedules'], ['', 'rule_separators']]),
			new SyncSection('synchronizeschedules', 'Firewall schedules', 'Firewall schedules', [['', 'schedules']]),
			new SyncSection('synchronizealiases', 'Firewall aliases', 'Firewall aliases', [['', 'aliases']]),
			new SyncSection('synchronizenat', 'NAT', 'NAT configuration', [['', 'nat'], ['', 'port_forwards'], ['', 'forward_separators'], ['', 'one_to_one'], ['', 'npt']]),
			new SyncSection('synchronizeipsec', 'IPsec', 'IPsec configuration', [['', 'ipsec']]),
			// As pinned, OpenVPN always takes the certificates with it (SyncPayload adds `synchronizecerts`).
			new SyncSection('synchronizeopenvpn', 'OpenVPN', 'OpenVPN configuration (includes certificates)', [['', 'openvpn']]),
			new SyncSection('synchronizedhcpd', 'DHCP server', 'DHCP server settings', [['', 'dhcpd'], ['', 'kea']]),
			new SyncSection('synchronizedhcrelay', 'DHCP relay', 'DHCP relay settings', [['', 'dhcrelay']]),
			new SyncSection('synchronizekea6', 'DHCPv6 server', 'DHCPv6 server and router advertisement settings', [['', 'dhcpdv6'], ['', 'kea6']]),
			new SyncSection('synchronizedhcrelay6', 'DHCPv6 relay', 'DHCPv6 relay settings', [['', 'dhcrelay6']]),
			new SyncSection('synchronizewol', 'Wake-on-LAN', 'Wake-on-LAN devices', [['', 'wol']]),
			new SyncSection('synchronizestaticroutes', 'Static routes', 'Static routes and gateways',
				[['', 'static_routing'], ['', 'gateway_groups'], ['', 'gateways']]),
			new SyncSection('synchronizevirtualip', 'Virtual IPs', 'Virtual IP addresses', [['virtualip', 'vip']]),
			new SyncSection('synchronizetrafficshaper', 'Traffic shaper (queues)', 'Traffic shaper configuration', [['', 'shaper']]),
			new SyncSection('synchronizetrafficshaperlimiter', 'Traffic shaper (limiters)', 'Traffic shaper limiters', [['', 'dnshaper']]),
			new SyncSection('synchronizednsforwarder', 'DNS', 'DNS forwarder and DNS resolver configuration', [['', 'unbound'], ['', 'dnsmasq']]),
			new SyncSection('synchronizecaptiveportal', 'Captive portal', 'Captive portal zones and voucher rolls (not live sessions)',
				[['', 'captiveportal'], ['', 'voucher']]),
		];
		$sections = [];
		foreach ($list as $section) {
			$sections[$section->flag] = $section;
		}
		return new self($sections);
	}

	/** @return array<string,SyncSection> every pinned switch, in the pinned order */
	public function all(): array {
		return $this->sections;
	}

	public function find(string $flag): ?SyncSection {
		return $this->sections[$flag] ?? null;
	}
}
