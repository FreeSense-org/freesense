<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Ntp\NtpStatusPage;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\Dns\ResolverStatusPage;
use FreeSense\Http\Dns\ResolverLogPage;

/* Core pages of the Status menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class StatusPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('status-interfaces', \FreeSense\Http\Interfaces\InterfaceStatusForm::PAGE, 'Interfaces', 'Status', null,
				ApiPermission::Interfaces, null, '/assets/status/interfaces.js', \FreeSense\Http\Interfaces\InterfaceStatusForm::class,
				\FreeSense\Http\Interfaces\InterfaceStatusPage::class),
			new PageDefinition('status-traffic-graph', \FreeSense\Http\Diagnostics\TrafficGraphPage::PAGE, 'Traffic Graph', 'Status', null,
				ApiPermission::TrafficGraph, null, '/assets/status/traffic-graph.js', null, \FreeSense\Http\Diagnostics\TrafficGraphPage::class,
				queryFields: \FreeSense\Http\Diagnostics\TrafficGraphPage::QUERY, tabGroup: 'status-graphs'),
			new PageDefinition('status-cpu-load', \FreeSense\Http\System\CpuLoadPage::PAGE, 'CPU Load', 'Status', 'Traffic Graph',
				ApiPermission::CpuLoad, null, '/assets/status/cpu-load.js', null, \FreeSense\Http\System\CpuLoadPage::class, tabGroup: 'status-graphs'),
			new PageDefinition('status-queues', \FreeSense\Http\Firewall\QueueStatusPage::PAGE, 'Queues', 'Status', null,
				ApiPermission::QueueStatus, null, '/assets/status/queues.js', null, \FreeSense\Http\Firewall\QueueStatusPage::class),
			new PageDefinition('status-filter-reload', \FreeSense\Http\Firewall\FilterReloadForm::PAGE, 'Filter Reload', 'Status', null,
				ApiPermission::FilterReloadPage, null, '/assets/status/filter-reload.js', \FreeSense\Http\Firewall\FilterReloadForm::class,
				\FreeSense\Http\Firewall\FilterReloadPage::class),
			new PageDefinition('status-restapi', \FreeSense\Http\System\RestApiStatusPage::PAGE, 'REST API', 'Status', null,
				ApiPermission::RestApiStatus, null, '/assets/status/rest-api.js', \FreeSense\Http\System\RestApiLogForm::class,
				\FreeSense\Http\System\RestApiStatusPage::class, queryFields: \FreeSense\Http\System\RestApiStatusPage::QUERY),
			new PageDefinition('status-dhcpv6-leases', \FreeSense\Http\Dhcp\Dhcp6LeaseForm::PAGE, 'DHCPv6 Leases', 'Status', null,
				\FreeSense\Auth\ApiPermission::Dhcp6Leases, null, '/assets/status/dhcpv6-leases.js', \FreeSense\Http\Dhcp\Dhcp6LeaseForm::class,
				\FreeSense\Http\Dhcp\Dhcp6LeasesPage::class, queryFields: \FreeSense\Http\Dhcp\Dhcp6LeasesPage::QUERY),
			new PageDefinition('status-ntp', NtpStatusPage::PAGE, 'NTP', 'Status', null,
				ApiPermission::NtpStatus, null, '/assets/status/ntp.js', null, NtpStatusPage::class,
				queryFields: ['q' => 'text:64', 'state' => 'enum:all|active|pps|candidate|selected|excess|pool|pending|outlier|falseticker']),
			new PageDefinition('status-logs-system', \FreeSense\Http\Logs\SystemLogPage::PAGE, 'System Logs', 'Status', 'System Logs',
				ApiPermission::SystemLogs, null, '/assets/status/system-log.js', \FreeSense\Http\Logs\ClearLogForm::class, \FreeSense\Http\Logs\SystemLogPage::class,
				queryFields: \FreeSense\Http\Logs\SystemLogPage::queryFields(), tabGroup: 'status-logs'),
			new PageDefinition('status-logs-packages', \FreeSense\Http\Logs\PackageLogPage::PAGE, 'Package Logs', 'Status', 'System Logs',
				ApiPermission::PackageLogs, null, '/assets/status/package-log.js', null, \FreeSense\Http\Logs\PackageLogPage::class,
				queryFields: \FreeSense\Http\Logs\PackageLogPage::QUERY, tabGroup: 'status-logs'),
			new PageDefinition('status-logs-resolver', ResolverLogPage::PAGE, 'DNS Resolver', 'Status', 'System Logs',
				ApiPermission::ResolverLog, null, '/assets/status/resolver-log.js', null, ResolverLogPage::class,
				queryFields: ['filter' => 'text:64', 'limit' => 'int:1:2000'], tabGroup: 'status-logs'),
			new PageDefinition('status-dns-resolver', ResolverStatusPage::PAGE, 'DNS Resolver', 'Status', null,
				ApiPermission::ResolverStatus, null, '/assets/status/dns-resolver.js', null, ResolverStatusPage::class,
				queryFields: ['view' => 'enum:speed|stats', 'q' => 'text:255', 'state' => 'enum:all|valid|expired', 'page' => 'int:1:1000']),
			new PageDefinition('status-upnp', \FreeSense\Http\Upnp\UpnpMappingsForm::PAGE, 'UPnP IGD & PCP', 'Status', null,
				ApiPermission::UpnpStatus, null, '/assets/status/upnp.js', \FreeSense\Http\Upnp\UpnpMappingsForm::class, \FreeSense\Http\Upnp\UpnpStatusPage::class,
				queryFields: ['q' => 'text:64', 'proto' => 'enum:all|tcp|udp']),
		];
	}
}
