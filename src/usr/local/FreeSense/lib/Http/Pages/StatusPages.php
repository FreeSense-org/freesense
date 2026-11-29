<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Ntp\NtpStatusPage;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\Dns\ResolverStatusPage;

/* Core pages of the Status menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class StatusPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('status-restapi', \FreeSense\Http\System\RestApiStatusPage::PAGE, 'REST API', 'Status', null,
				ApiPermission::RestApiStatus, null, '/assets/status/rest-api.js', \FreeSense\Http\System\RestApiLogForm::class,
				\FreeSense\Http\System\RestApiStatusPage::class, queryFields: \FreeSense\Http\System\RestApiStatusPage::QUERY),
			new PageDefinition('status-dhcpv6-leases', \FreeSense\Http\Dhcp\Dhcp6LeaseForm::PAGE, 'DHCPv6 Leases', 'Status', null,
				\FreeSense\Auth\ApiPermission::Dhcp6Leases, null, '/assets/status/dhcpv6-leases.js', \FreeSense\Http\Dhcp\Dhcp6LeaseForm::class,
				\FreeSense\Http\Dhcp\Dhcp6LeasesPage::class, queryFields: \FreeSense\Http\Dhcp\Dhcp6LeasesPage::QUERY),
			new PageDefinition('status-ntp', NtpStatusPage::PAGE, 'NTP', 'Status', null,
				ApiPermission::NtpStatus, null, '/assets/status/ntp.js', null, NtpStatusPage::class,
				queryFields: ['q' => 'text:64', 'state' => 'enum:all|active|pps|candidate|selected|excess|pool|pending|outlier|falseticker']),
			new PageDefinition('status-dns-resolver', ResolverStatusPage::PAGE, 'DNS Resolver', 'Status', null,
				ApiPermission::ResolverStatus, null, '/assets/status/dns-resolver.js', null, ResolverStatusPage::class,
				queryFields: ['view' => 'enum:speed|stats', 'q' => 'text:255', 'state' => 'enum:all|valid|expired', 'page' => 'int:1:1000']),
		];
	}
}
