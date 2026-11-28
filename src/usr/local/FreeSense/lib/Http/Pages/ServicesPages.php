<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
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
			new PageDefinition('services-ntp', NtpForm::PAGE, 'Settings', 'Services', 'NTP',
				ApiPermission::Ntp, null, '/assets/services/ntp.js', NtpForm::class, NtpPage::class, tabGroup: 'services-ntp'),
			new PageDefinition('services-ntp-acls', NtpForm::ACLS_PAGE, 'ACLs', 'Services', 'NTP',
				ApiPermission::NtpAcls, null, '/assets/services/ntp-acls.js', null, NtpPage::class, tabGroup: 'services-ntp'),
			new PageDefinition('services-ntp-gps', NtpForm::GPS_PAGE, 'Serial GPS', 'Services', 'NTP',
				ApiPermission::NtpGps, null, '/assets/services/ntp-gps.js', null, NtpPage::class, tabGroup: 'services-ntp'),
			new PageDefinition('services-ntp-pps', NtpForm::PPS_PAGE, 'PPS', 'Services', 'NTP',
				ApiPermission::NtpPps, null, '/assets/services/ntp-pps.js', null, NtpPage::class, tabGroup: 'services-ntp'),
		];
	}
}
