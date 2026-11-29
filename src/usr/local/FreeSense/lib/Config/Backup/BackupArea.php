<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Backup;

/** The pinned "Backup area" choices and the 2.0 top-level sections each one covers. */
enum BackupArea: string {
	case Aliases = 'aliases';
	case CaptivePortal = 'captiveportal';
	case Vouchers = 'voucher';
	case DnsForwarder = 'dnsmasq';
	case DnsResolver = 'unbound';
	case Dhcp = 'dhcpd';
	case Dhcp6 = 'dhcpdv6';
	case DynamicDns = 'dyndnses';
	case FirewallRules = 'filter';
	case Interfaces = 'interfaces';
	case Ipsec = 'ipsec';
	case Limiters = 'dnshaper';
	case Nat = 'nat';
	case OpenVpn = 'openvpn';
	case Packages = 'installedpackages';
	case Cron = 'cron';
	case Syslog = 'syslog';
	case System = 'system';
	case StaticRoutes = 'staticroutes';
	case Tunables = 'sysctl';
	case Snmp = 'snmpd';
	case TrafficShaper = 'shaper';
	case Vlans = 'vlans';
	case WakeOnLan = 'wol';

	public function label(): string {
		return match ($this) {
			self::Aliases => 'Aliases', self::CaptivePortal => 'Captive Portal', self::Vouchers => 'Captive Portal Vouchers',
			self::DnsForwarder => 'DNS Forwarder', self::DnsResolver => 'DNS Resolver', self::Dhcp => 'DHCP Server', self::Dhcp6 => 'DHCPv6 Server',
			self::DynamicDns => 'Dynamic DNS', self::FirewallRules => 'Firewall Rules', self::Interfaces => 'Interfaces', self::Ipsec => 'IPSEC', self::Limiters => 'Limiters', self::TrafficShaper => 'Traffic Shaper',
			self::Nat => 'NAT', self::OpenVpn => 'OpenVPN', self::Packages => 'Package Manager', self::Cron => 'Scheduled Tasks', self::Syslog => 'Syslog',
			self::System => 'System', self::StaticRoutes => 'Static routes', self::Tunables => 'System tunables', self::Snmp => 'SNMP Server',
			self::Vlans => 'VLANS', self::WakeOnLan => 'Wake-on-LAN',
		};
	}

	/** @return list<string> */
	public function sections(): array {
		return match ($this) {
			self::Dhcp => ['dhcpd', 'kea'],
			self::Dhcp6 => ['dhcpdv6', 'kea6'],
			self::DynamicDns => ['dyndnses', 'dnsupdates', 'checkipservices'],
			self::FirewallRules => ['filter', 'firewall', 'rule_separators'],
			self::Nat => ['nat', 'port_forwards', 'one_to_one', 'npt', 'forward_separators'],
			self::StaticRoutes => ['staticroutes', 'static_routing'],
			default => [$this->value],
		};
	}

	/** The extra data files this area can carry (BackupExtraData groups). */
	public function extraData(): ?string {
		return match ($this) {
			self::CaptivePortal, self::Vouchers => 'portal',
			self::Dhcp => 'dhcp',
			self::Dhcp6 => 'dhcp6',
			default => null,
		};
	}
}
