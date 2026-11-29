<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns\Forwarder;

use DOMDocument;
use DOMXPath;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\System\GeneralSettings;
use FreeSense\System\Networking\NetworkingSettings;
use Throwable;

/**
 * The dnsmasq command line and hosts file of the saved settings. dnsmasq gets arguments only (`-C /dev/null`), as in 1.2,
 * so custom options keep their meaning. Selected interfaces that have no address never widen the listener to every
 * interface: the forwarder then answers on the loopback address only.
 */
final readonly class ForwarderConfig {
	public const string HOSTS = '/var/etc/freesense-dns-forwarder.hosts';
	/** Options 1.2 always passes unless the custom options set them. */
	private const array STANDARD = ['dns-forward-max' => '5000', 'cache-size' => '10000', 'local-ttl' => '1'];
	private const array PRIVATE_REVERSE = ['10.in-addr.arpa', '168.192.in-addr.arpa'];

	/** @param list<string> $arguments */
	private function __construct(public array $arguments, public string $hosts) {}

	/**
	 * Null when the forwarder is disabled.
	 * @param list<string> $dnsServers the System DNS servers, saved and learned
	 */
	public static function fromDocument(DOMDocument $document, InterfaceSnapshot $interfaces, array $dnsServers,
		string $hostsFile = self::HOSTS): ?self {
		$settings = ForwarderSettings::fromDocument($document);
		if (!$settings->enabled()) return null;
		$path = new DOMXPath($document);
		$ipv6 = NetworkingSettings::fromDocument($document)->flag('ipv6allow');
		$arguments = ['--keep-in-foreground', '--conf-file=/dev/null', '--no-hosts', '--addn-hosts=' . $hostsFile];
		if ($settings->port !== '') $arguments[] = '--port=' . $settings->port;
		if ($settings->interfaces !== []) {
			$addresses = self::listenAddresses($document, $settings, $interfaces, $ipv6);
			foreach ($addresses === [] ? ['127.0.0.1'] : $addresses as $address) {
				$arguments[] = '--listen-address=' . $address;
			}
			if ($settings->flag('strictbind')) $arguments[] = '--bind-interfaces';
		}
		$domains = ForwarderOverrides::domains($document);
		if ($settings->flag('no_private_reverse')) {
			$overridden = array_column($domains, 'domain');
			$zones = [...self::PRIVATE_REVERSE, ...array_map(static fn(int $n): string => "$n.172.in-addr.arpa", range(16, 31))];
			foreach (array_diff($zones, $overridden) as $zone) $arguments[] = "--server=/$zone/";
		}
		$rebind = $path->query('/freesense/system/webgui/nodnsrebindcheck')->length === 0;
		foreach ($domains as $row) {
			if (!self::safeDomain($row['domain']) || !ForwarderOverrides::server($row['ip'])
				|| ($row['source'] !== '' && filter_var($row['source'], FILTER_VALIDATE_IP) === false)) continue;
			$server = $row['ip'] === '!' ? '' : $row['ip'] . ($row['source'] === '' ? '' : '@' . $row['source']);
			$arguments[] = "--server=/{$row['domain']}/$server";
			if ($rebind) $arguments[] = "--rebind-domain-ok=/{$row['domain']}/";
		}
		// Never resolv.conf: it can point back at this forwarder.
		$arguments[] = '--no-resolv';
		if (!$settings->flag('no_system_dns')) {
			foreach (array_unique($dnsServers) as $server) {
				$literal = explode('%', $server, 2)[0];
				if (filter_var($literal, FILTER_VALIDATE_IP) === false || str_starts_with($literal, '127.') || $literal === '::1') continue;
				$arguments[] = '--server=' . $server;
			}
		}
		if ($rebind) array_push($arguments, '--rebind-localhost-ok', '--stop-dns-rebind');
		$arguments[] = $settings->flag('strict_order') ? '--strict-order' : '--all-servers';
		if ($settings->flag('domain_needed')) $arguments[] = '--domain-needed';
		$standard = self::STANDARD;
		foreach (ForwarderSettings::options($settings->customOptions) as $option) {
			$arguments[] = '--' . $option;
			unset($standard[explode('=', $option, 2)[0]]);
		}
		foreach ($standard as $name => $value) $arguments[] = "--$name=$value";
		return new self($arguments, ForwarderHosts::render($document, $settings));
	}

	/** @return list<string> */
	private static function listenAddresses(DOMDocument $document, ForwarderSettings $settings, InterfaceSnapshot $interfaces, bool $ipv6): array {
		$addresses = [];
		// Strict binding does not work with IPv6 (1.2).
		$six = $ipv6 && !$settings->flag('strictbind');
		foreach ($settings->interfaces as $entry) {
			if (!ResolverInterfaces::valid($entry) || $entry === ResolverInterfaces::ALL) continue;
			if ($entry === ResolverInterfaces::LOCALHOST) {
				$addresses[] = '127.0.0.1';
				if ($six) $addresses[] = '::1';
				continue;
			}
			try {
				$found = ResolverInterfaces::addresses($document, $entry, $interfaces, $six);
			} catch (Throwable) {
				continue;
			}
			foreach ($found as $row) {
				$address = explode('%', $row['address'], 2)[0];
				if ($six || !str_contains($address, ':')) $addresses[] = $address;
			}
		}
		return array_values(array_unique($addresses));
	}

	private static function safeDomain(string $domain): bool {
		return preg_match('/\A[A-Za-z0-9_.-]{1,253}\z/', $domain) === 1;
	}

	/**
	 * The System DNS servers dnsmasq forwards to: the saved ones and, when allowed, those learned from the WAN.
	 * @param string $root prefix of the learned server files, for tests
	 * @return list<string>
	 */
	public static function systemServers(DOMDocument $document, string $root = ''): array {
		try {
			$settings = GeneralSettings::fromDocument($document);
		} catch (Throwable) {
			return [];
		}
		$servers = [];
		if ($settings->dnsAllowOverride) {
			foreach (glob($root . '/var/etc/nameserver_*') ?: [] as $file) {
				foreach (preg_split('/\R/', (string)@file_get_contents($file, length: 4096), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $line) {
					if (filter_var(trim($line), FILTER_VALIDATE_IP) !== false) $servers[] = trim($line);
				}
			}
		}
		foreach ($settings->dnsServers as $entry) $servers[] = $entry->address;
		return array_values(array_unique($servers));
	}

	/** Whether the firewall itself can resolve through the forwarder: enabled, on port 53 and listening on the loopback. */
	public static function servesLocalhost(DOMDocument $document): bool {
		try {
			$settings = ForwarderSettings::fromDocument($document);
		} catch (Throwable) {
			return false;
		}
		return $settings->enabled() && $settings->listenPort() === 53
			&& ($settings->interfaces === [] || in_array(ResolverInterfaces::LOCALHOST, $settings->interfaces, true));
	}

	/** Whether DHCP and router advertisements should hand out the firewall's address on this interface as DNS server. */
	public static function listensOn(DOMDocument $document, string $role): bool {
		try {
			$settings = ForwarderSettings::fromDocument($document);
		} catch (Throwable) {
			return false;
		}
		return $settings->enabled() && $settings->listenPort() === 53
			&& ($settings->interfaces === [] || in_array($role, $settings->interfaces, true));
	}
}
