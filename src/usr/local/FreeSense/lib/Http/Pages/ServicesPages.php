<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Dns\ForwarderForm;
use FreeSense\Http\Dns\ForwarderPage;
use FreeSense\Http\DynamicDns\CheckIpForm;
use FreeSense\Http\DynamicDns\DynamicDnsForm;
use FreeSense\Http\DynamicDns\DynamicDnsPage;
use FreeSense\Http\DynamicDns\Rfc2136Form;
use FreeSense\Http\WakeOnLan\WakeOnLanForm;
use FreeSense\Http\WakeOnLan\WakeOnLanPage;
use FreeSense\Http\Dns\HostOverrideForm;
use FreeSense\Http\Dns\HostOverridePage;
use FreeSense\Http\Ntp\NtpForm;
use FreeSense\Http\Ntp\NtpPage;
use FreeSense\Http\PageDefinition;

/* Core pages of the Services menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class ServicesPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('dns-host-overrides', HostOverrideForm::PAGE, 'Host Overrides', 'Services', 'DNS Resolver',
				ApiPermission::Resolver, ApiPermission::DnsHostEditor, '/assets/services/dns-hosts.js',
				HostOverrideForm::class, HostOverridePage::class, ['/edit', '/edit/{id}'], tabGroup: 'services-dnsresolver'),
			new PageDefinition('dhcpv6-server', \FreeSense\Http\Dhcp\Dhcp6Form::PAGE, 'DHCPv6 Server', 'Services', null,
				ApiPermission::Dhcp6, ApiPermission::Dhcp6MappingEditor, '/assets/services/dhcpv6.js',
				\FreeSense\Http\Dhcp\Dhcp6Form::class, \FreeSense\Http\Dhcp\Dhcp6Page::class, queryFields: ['if' => 'text:32']),
			new PageDefinition('dhcpv6-settings', \FreeSense\Http\Dhcp\Dhcp6SettingsForm::PAGE, 'Settings', 'Services', 'DHCPv6 Server',
				ApiPermission::Dhcp6Settings, null, '/assets/services/dhcpv6-settings.js',
				\FreeSense\Http\Dhcp\Dhcp6SettingsForm::class, \FreeSense\Http\Dhcp\Dhcp6SettingsPage::class),
			new PageDefinition('dhcp-relay', \FreeSense\Http\Dhcp\RelayForm::PAGE4, 'DHCP Relay', 'Services', null,
				ApiPermission::DhcpRelay, null, '/assets/services/dhcp-relay.js', \FreeSense\Http\Dhcp\RelayForm::class, \FreeSense\Http\Dhcp\RelayPage::class),
			new PageDefinition('dhcpv6-relay', \FreeSense\Http\Dhcp\RelayForm::PAGE6, 'DHCPv6 Relay', 'Services', null,
				ApiPermission::Dhcp6Relay, null, '/assets/services/dhcpv6-relay.js', \FreeSense\Http\Dhcp\Relay6Form::class, \FreeSense\Http\Dhcp\RelayPage::class),
			new PageDefinition('services-dns-forwarder', ForwarderForm::PAGE, 'General Settings', 'Services', 'DNS Forwarder',
				ApiPermission::DnsForwarder, null, '/assets/services/dns-forwarder.js', ForwarderForm::class, ForwarderPage::class,
				tabGroup: 'services-dnsforwarder'),
			new PageDefinition('dns-forwarder-hosts', ForwarderForm::HOSTS_PAGE, 'Host Overrides', 'Services', 'DNS Forwarder',
				ApiPermission::DnsForwarder, null, '/assets/services/dns-forwarder-hosts.js', null, ForwarderPage::class,
				queryFields: ['q' => 'text:253'], tabGroup: 'services-dnsforwarder'),
			new PageDefinition('dns-forwarder-domains', ForwarderForm::DOMAINS_PAGE, 'Domain Overrides', 'Services', 'DNS Forwarder',
				ApiPermission::DnsForwarder, null, '/assets/services/dns-forwarder-domains.js', null, ForwarderPage::class,
				queryFields: ['q' => 'text:253'], tabGroup: 'services-dnsforwarder'),
			new PageDefinition('services-dynamic-dns', DynamicDnsForm::PAGE, 'Dynamic DNS Clients', 'Services', 'Dynamic DNS',
				ApiPermission::DynamicDns, null, '/assets/services/dynamic-dns.js', DynamicDnsForm::class, DynamicDnsPage::class,
				queryFields: ['q' => 'text:253'], tabGroup: 'services-dyndns'),
			new PageDefinition('services-rfc2136', Rfc2136Form::PAGE, 'RFC 2136 Clients', 'Services', 'Dynamic DNS',
				ApiPermission::Rfc2136, null, '/assets/services/rfc2136.js', Rfc2136Form::class, DynamicDnsPage::class,
				queryFields: ['q' => 'text:253'], tabGroup: 'services-dyndns'),
			new PageDefinition('services-check-ip', CheckIpForm::PAGE, 'Check IP Services', 'Services', 'Dynamic DNS',
				ApiPermission::CheckIp, null, '/assets/services/check-ip.js', CheckIpForm::class, DynamicDnsPage::class,
				tabGroup: 'services-dyndns'),
			new PageDefinition('services-wake-on-lan', WakeOnLanForm::PAGE, 'Wake-on-LAN', 'Services', null,
				ApiPermission::WakeOnLan, null, '/assets/services/wake-on-lan.js', WakeOnLanForm::class, WakeOnLanPage::class,
				queryFields: ['q' => 'text:253', 'add' => 'enum:1', 'interface' => 'text:32', 'mac' => 'text:17', 'descr' => 'text:255']),
			new PageDefinition('services-ntp', NtpForm::PAGE, 'Settings', 'Services', 'NTP',
				ApiPermission::Ntp, null, '/assets/services/ntp.js', NtpForm::class, NtpPage::class, tabGroup: 'services-ntp'),
			new PageDefinition('services-ntp-acls', NtpForm::ACLS_PAGE, 'ACLs', 'Services', 'NTP',
				ApiPermission::NtpAcls, null, '/assets/services/ntp-acls.js', null, NtpPage::class, tabGroup: 'services-ntp'),
			new PageDefinition('services-ntp-gps', NtpForm::GPS_PAGE, 'Serial GPS', 'Services', 'NTP',
				ApiPermission::NtpGps, null, '/assets/services/ntp-gps.js', null, NtpPage::class, tabGroup: 'services-ntp'),
			new PageDefinition('services-ntp-pps', NtpForm::PPS_PAGE, 'PPS', 'Services', 'NTP',
				ApiPermission::NtpPps, null, '/assets/services/ntp-pps.js', null, NtpPage::class, tabGroup: 'services-ntp'),
			new PageDefinition('services-igmp-proxy', \FreeSense\Http\IgmpProxy\IgmpProxyForm::PAGE, 'IGMP Proxy', 'Services', null,
				ApiPermission::IgmpProxy, null, '/assets/services/igmp-proxy.js', \FreeSense\Http\IgmpProxy\IgmpProxyForm::class,
				\FreeSense\Http\IgmpProxy\IgmpProxyPage::class),
			new PageDefinition('services-snmp', \FreeSense\Http\Snmp\SnmpForm::PAGE, 'SNMP', 'Services', null,
				ApiPermission::Snmp, null, '/assets/services/snmp.js', \FreeSense\Http\Snmp\SnmpForm::class, \FreeSense\Http\Snmp\SnmpPage::class),
			new PageDefinition('services-upnp', \FreeSense\Http\Upnp\UpnpForm::PAGE, 'UPnP IGD & PCP', 'Services', null,
				ApiPermission::Upnp, null, '/assets/services/upnp.js', \FreeSense\Http\Upnp\UpnpForm::class, \FreeSense\Http\Upnp\UpnpPage::class),
		];
	}
}
