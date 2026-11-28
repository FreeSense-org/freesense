<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** Pure text for /etc/resolv.conf, /etc/resolvconf.conf and the local part of /etc/hosts. Writing and reading live elsewhere. */
final readonly class NameResolution {
	public const string RESOLVCONF = "resolv_conf=\"/dev/null\"\n";

	/**
	 * @param list<string> $dynamicServers DNS servers learned from WAN DHCP/PPP, used only when the override is allowed
	 * @param list<string> $searchDomains search domains learned the same way
	 */
	public function resolvConf(GeneralSettings $settings, bool $localResolver, array $dynamicServers = [], array $searchDomains = [], bool $edns = false): string {
		$servers = [];
		if ($localResolver && $settings->dnsResolution !== 'remote') array_push($servers, '127.0.0.1', '::1');
		if ($settings->dnsResolution !== 'local') {
			if ($settings->dnsAllowOverride) array_push($servers, ...$dynamicServers);
			foreach ($settings->dnsServers as $entry) $servers[] = $entry->address;
		}
		$text = '';
		foreach (array_values(array_unique($servers)) as $server) $text .= "nameserver $server\n";
		$search = $settings->dnsAllowOverride ? array_values(array_unique($searchDomains)) : [];
		// One search line with all domains: the resolver honours only the last line when several are present.
		if ($search !== []) $text .= 'search ' . implode(' ', $search) . "\n";
		elseif ($settings->domain !== '') $text .= "search {$settings->domain}\n";
		if ($edns) $text .= "options edns0\n";
		return $text;
	}

	/** @param list<string> $addresses the firewall's own addresses that carry its host name */
	public function hosts(GeneralSettings $settings, array $addresses): string {
		$domain = $settings->domain;
		$local = $domain === '' ? 'localhost' : "localhost localhost.$domain";
		$text = "127.0.0.1\t$local\n::1\t$local\n";
		foreach ($addresses as $address) {
			$text .= $address . "\t" . ($domain === '' ? $settings->hostname : $settings->fqdn() . ' ' . $settings->hostname) . "\n";
		}
		return $text;
	}
}
