<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/**
 * The allowlist of configuration the high availability sync may send or accept: one entry per pinned `synchronize*`
 * element of `hasync`. Nothing outside these parts is ever read from or written to a peer.
 */
final readonly class SyncSections {
	/** @param array<string,SyncSection> $sections keyed by the pinned element name */
	private function __construct(private array $sections) {}

	public static function standard(): self {
		$list = [
			new SyncSection('synchronizeusers', 'Users and Groups', 'User manager users and groups',
				[['system', 'user'], ['system', 'group'], ['system', 'nextuid'], ['system', 'nextgid']]),
			new SyncSection('synchronizeauthservers', 'Authentication servers', 'Authentication servers (for example LDAP, RADIUS)', [['system', 'authserver']]),
			new SyncSection('synchronizecerts', 'Certificates', 'Certificate authorities, certificates and revocation lists', [['', 'ca'], ['', 'cert'], ['', 'crl']]),
			new SyncSection('synchronizerules', 'Firewall rules', 'Firewall rules', [['', 'filter']]),
			new SyncSection('synchronizeschedules', 'Firewall schedules', 'Firewall schedules', []),
			new SyncSection('synchronizealiases', 'Firewall aliases', 'Firewall aliases', [['', 'aliases']]),
			new SyncSection('synchronizenat', 'NAT', 'NAT configuration', [['', 'nat']]),
			new SyncSection('synchronizeipsec', 'IPsec', 'IPsec configuration', []),
			new SyncSection('synchronizeopenvpn', 'OpenVPN', 'OpenVPN configuration', []),
			new SyncSection('synchronizedhcpd', 'DHCP server', 'DHCP server settings', [['', 'dhcpd']]),
			new SyncSection('synchronizedhcrelay', 'DHCP relay', 'DHCP relay settings', []),
			new SyncSection('synchronizekea6', 'DHCPv6 server', 'DHCPv6 server settings', []),
			new SyncSection('synchronizedhcrelay6', 'DHCPv6 relay', 'DHCPv6 relay settings', []),
			new SyncSection('synchronizewol', 'Wake-on-LAN', 'Wake-on-LAN server settings', []),
			new SyncSection('synchronizestaticroutes', 'Static routes', 'Static routes and gateways', [['', 'staticroutes'], ['', 'gateways']]),
			new SyncSection('synchronizevirtualip', 'Virtual IPs', 'Virtual IP addresses', [['virtualip', 'vip']]),
			new SyncSection('synchronizetrafficshaper', 'Traffic shaper (queues)', 'Traffic shaper configuration', []),
			new SyncSection('synchronizetrafficshaperlimiter', 'Traffic shaper (limiters)', 'Traffic shaper limiters', []),
			new SyncSection('synchronizednsforwarder', 'DNS', 'DNS forwarder and DNS resolver configuration', [['', 'unbound'], ['', 'dnsmasq']]),
			new SyncSection('synchronizecaptiveportal', 'Captive portal', 'Captive portal', []),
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

	/** @return array<string,SyncSection> the switches whose feature exists in this release */
	public function built(): array {
		return array_filter($this->sections, static fn(SyncSection $section): bool => $section->built());
	}

	public function find(string $flag): ?SyncSection {
		return $this->sections[$flag] ?? null;
	}
}
