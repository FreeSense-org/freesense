<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns\Forwarder;

use DOMDocument;
use DOMXPath;
use FreeSense\Dns\DhcpRegistration;
use InvalidArgumentException;

/**
 * The names the forwarder answers itself: the firewall's own entries, the host overrides with their additional names and,
 * as configured, DHCP static mappings. "Resolve DHCP mappings first" puts the overrides before the mappings, which decides
 * the name a reverse lookup returns (pinned system_hosts_entries()).
 */
final class ForwarderHosts {
	public static function render(DOMDocument $document, ForwarderSettings $settings): string {
		$path = new DOMXPath($document);
		$domain = trim($path->evaluate('string(/freesense/system/domain)'));
		$host = trim($path->evaluate('string(/freesense/system/hostname)'));
		$local = [['127.0.0.1', 'localhost', $domain === '' ? null : "localhost.$domain"], ['::1', 'localhost', $domain === '' ? null : "localhost.$domain"]];
		if ($host !== '' && $domain !== '') {
			foreach (['ipaddr', 'ipaddrv6'] as $field) {
				$address = trim($path->evaluate("string(/freesense/interfaces/lan/$field)"));
				if (filter_var($address, FILTER_VALIDATE_IP) !== false) $local[] = [$address, "$host.$domain", $host];
			}
		}
		$overrides = [];
		foreach (ForwarderOverrides::hosts($document) as $row) {
			foreach ([['host' => $row['host'], 'domain' => $row['domain']], ...$row['aliases']] as $name) {
				$overrides[] = [$row['ip'], ($name['host'] === '' ? '' : $name['host'] . '.') . $name['domain'],
					$name['host'] === '' ? null : $name['host']];
			}
		}
		$mappings = self::mappings($document, $settings->flag('regdhcpstatic'), $domain);
		$entries = $settings->flag('dhcpfirst') ? [...$local, ...$overrides, ...$mappings] : [...$local, ...$mappings, ...$overrides];
		$lines = ['# Written by FreeSense (Services > DNS Forwarder).'];
		foreach ($entries as [$address, $first, $second]) {
			// One line per entry; anything that could start another line or option is left out.
			if (filter_var($address, FILTER_VALIDATE_IP) === false || preg_match('/\A[A-Za-z0-9_.-]{1,253}\z/', $first) !== 1) continue;
			$lines[] = $address . "\t" . $first
				. ($second !== null && preg_match('/\A[A-Za-z0-9_.-]{1,253}\z/', $second) === 1 ? ' ' . $second : '');
		}
		return implode("\n", $lines) . "\n";
	}

	/**
	 * Static mappings with an address and host name: all of an enabled server with "Register DHCP static mappings", else
	 * those whose early DNS registration policy asks for it.
	 * @return list<array{0:string,1:string,2:string}>
	 */
	private static function mappings(DOMDocument $document, bool $static, string $system): array {
		$path = new DOMXPath($document);
		$result = [];
		foreach (['dhcpd' => ['kea', 'ipaddr'], 'dhcpdv6' => ['kea6', 'ipaddrv6']] as $section => [$defaults, $field]) {
			$global = $path->query("/freesense/$defaults/earlydnsreg")->length > 0;
			foreach ($path->query("/freesense/$section/*") as $server) {
				$enabled = $path->query('enable', $server)->length > 0;
				// Suffix addresses of tracking interfaces need the live prefix.
				if ($field === 'ipaddrv6' && trim($path->evaluate("string(/freesense/interfaces/{$server->nodeName}/ipaddrv6)")) === 'track6') continue;
				$subnet = trim($path->evaluate('string(earlydnsregpolicy)', $server)) ?: 'default';
				$zone = trim($path->evaluate('string(domain)', $server));
				foreach ($path->query('staticmap', $server) as $map) {
					$address = trim($path->evaluate("string($field)", $map));
					$name = trim($path->evaluate('string(hostname)', $map));
					$policy = trim($path->evaluate('string(earlydnsregpolicy)', $map)) ?: 'default';
					try {
						$early = DhcpRegistration::enabled($global, $subnet, $policy);
					} catch (InvalidArgumentException) {
						$early = false;
					}
					if ($address === '' || $name === '' || !(($static && $enabled) || $early)) continue;
					$own = trim($path->evaluate('string(domain)', $map)) ?: ($zone ?: $system);
					$result[] = [$address, $own === '' ? $name : "$name.$own", $name];
				}
			}
		}
		return $result;
	}
}
