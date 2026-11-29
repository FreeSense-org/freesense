<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use FreeSense\DynamicDns\Providers\AzureProvider;
use FreeSense\DynamicDns\Providers\ClouDnsProvider;
use FreeSense\DynamicDns\Providers\CloudflareProvider;
use FreeSense\DynamicDns\Providers\CustomProvider;
use FreeSense\DynamicDns\Providers\DigitalOceanProvider;
use FreeSense\DynamicDns\Providers\DnsimpleProvider;
use FreeSense\DynamicDns\Providers\DreamHostProvider;
use FreeSense\DynamicDns\Providers\GandiProvider;
use FreeSense\DynamicDns\Providers\GoDaddyProvider;
use FreeSense\DynamicDns\Providers\HoverProvider;
use FreeSense\DynamicDns\Providers\LinodeProvider;
use FreeSense\DynamicDns\Providers\LuaDnsProvider;
use FreeSense\DynamicDns\Providers\MythicBeastsProvider;
use FreeSense\DynamicDns\Providers\NameComProvider;
use FreeSense\DynamicDns\Providers\OdsProvider;
use FreeSense\DynamicDns\Providers\OneComProvider;
use FreeSense\DynamicDns\Providers\PorkbunProvider;
use FreeSense\DynamicDns\Providers\Route53Provider;
use FreeSense\DynamicDns\Providers\UrlProvider;
use FreeSense\DynamicDns\Providers\YandexProvider;
use InvalidArgumentException;

/** The services 1.2 offers: their saved type values, labels, the fields each one uses and the class that talks to it. */
final class ProviderCatalog {
	/** type value => label, in the order of the 1.2 "Service Type" list */
	private const array LABELS = [
		'all-inkl' => 'All-Inkl.com', 'azure' => 'Azure DNS', 'azurev6' => 'Azure DNS (v6)', 'citynetwork' => 'City Network',
		'cloudflare' => 'Cloudflare', 'cloudflare-v6' => 'Cloudflare (v6)', 'cloudns' => 'ClouDNS', 'custom' => 'Custom',
		'custom-v6' => 'Custom (v6)', 'desec' => 'deSEC', 'desec-v6' => 'deSEC (v6)', 'digitalocean' => 'DigitalOcean',
		'digitalocean-v6' => 'DigitalOcean (v6)', 'dnsexit' => 'DNSexit', 'dnsimple' => 'DNSimple', 'dnsimple-v6' => 'DNSimple (v6)',
		'dnsmadeeasy' => 'DNS Made Easy', 'dnsomatic' => 'DNS-O-Matic', 'domeneshop' => 'Domeneshop', 'domeneshop-v6' => 'Domeneshop (v6)',
		'dreamhost' => 'DreamHost', 'dreamhost-v6' => 'Dreamhost (v6)', 'duiadns' => 'DuiaDns.net', 'duiadns-v6' => 'DuiaDns.net (v6)',
		'dyfi' => 'DY.fi', 'dyndns' => 'DynDNS (dynamic)', 'dyndns-custom' => 'DynDNS (custom)', 'dyndns-static' => 'DynDNS (static)',
		'dyns' => 'DyNS', 'dynv6' => 'Dynv6', 'dynv6-v6' => 'Dynv6 (v6)', 'easydns' => 'easyDNS', 'easydns-v6' => 'easyDNS (v6)',
		'eurodns' => 'Euro Dns', 'freedns' => 'freeDNS', 'freedns-v6' => 'freeDNS (v6)', 'freedns2' => 'freeDNS API Version 2',
		'freedns2-v6' => 'freeDNS API Version 2 (v6)', 'glesys' => 'GleSYS', 'gandi-livedns' => 'Gandi LiveDNS',
		'gandi-livedns-v6' => 'Gandi LiveDNS (v6)', 'godaddy' => 'GoDaddy', 'godaddy-v6' => 'GoDaddy (v6)', 'googledomains' => 'Google Domains',
		'gratisdns' => 'GratisDNS', 'he-net' => 'HE.net', 'he-net-v6' => 'HE.net (v6)', 'he-net-tunnelbroker' => 'HE.net Tunnelbroker',
		'hover' => 'Hover', 'linode' => 'Linode', 'linode-v6' => 'Linode (v6)', 'loopia' => 'Loopia', 'luadns' => 'LuaDNS',
		'luadns-v6' => 'LuaDNS (v6)', 'mythicbeasts' => 'Mythic Beasts', 'mythicbeasts-v6' => 'Mythic Beasts (v6)', 'name.com' => 'Name.com',
		'name.com-v6' => 'Name.com (v6)', 'namecheap' => 'Namecheap', 'nicru' => 'NIC.RU', 'nicru-v6' => 'NIC.RU (v6)', 'noip' => 'No-IP',
		'noip-v6' => 'No-IP (v6)', 'noip-free' => 'No-IP (free)', 'noip-free-v6' => 'No-IP (free-v6)', 'onecom' => 'One.com',
		'onecom-v6' => 'One.com (v6)', 'ods' => 'ODS.org', 'opendns' => 'OpenDNS', 'ovh-dynhost' => 'OVH DynHOST', 'route53' => 'Route 53',
		'route53-v6' => 'Route 53 (v6)', 'selfhost' => 'SelfHost', 'spdyn' => 'SPDYN', 'spdyn-v6' => 'SPDYN (v6)', 'strato' => 'Strato',
		'yandex' => 'Yandex', 'yandex-v6' => 'Yandex (v6)', 'zoneedit' => 'ZoneEdit', 'porkbun' => 'Porkbun', 'porkbun-v6' => 'Porkbun (v6)',
	];

	/** Providers whose host and domain name are entered separately (the domain is the zone at the provider). */
	private const array SPLIT = ['cloudflare', 'cloudflare-v6', 'cloudns', 'digitalocean', 'digitalocean-v6', 'gandi-livedns',
		'gandi-livedns-v6', 'godaddy', 'godaddy-v6', 'gratisdns', 'linode', 'linode-v6', 'luadns', 'luadns-v6', 'mythicbeasts',
		'mythicbeasts-v6', 'namecheap', 'name.com', 'name.com-v6', 'onecom', 'onecom-v6', 'porkbun', 'porkbun-v6', 'yandex', 'yandex-v6'];

	/** Providers that do not need a user name. */
	private const array NO_USERNAME = ['cloudflare', 'cloudflare-v6', 'desec', 'desec-v6', 'digitalocean', 'digitalocean-v6',
		'dnsmadeeasy', 'freedns', 'freedns-v6', 'freedns2', 'freedns2-v6', 'gandi-livedns', 'gandi-livedns-v6', 'linode', 'linode-v6',
		'namecheap', 'yandex', 'yandex-v6', 'dnsexit'];

	/** "@" as the host name means the zone itself. */
	private const array APEX = ['digitalocean', 'digitalocean-v6', 'godaddy', 'godaddy-v6', 'luadns', 'luadns-v6', 'namecheap'];
	private const array WILDCARD_HOST = ['desec', 'desec-v6', 'digitalocean', 'digitalocean-v6', 'godaddy', 'godaddy-v6', 'googledomains',
		'luadns', 'luadns-v6', 'namecheap'];

	/** IPv6 record providers whose update server is only reachable over IPv4, as 1.2. */
	private const array UPDATE_OVER_IPV4 = ['dnsimple-v6', 'dreamhost-v6', 'duiadns-v6', 'easydns-v6', 'freedns-v6', 'gandi-livedns-v6',
		'godaddy-v6', 'he-net-v6', 'name.com-v6', 'nicru-v6', 'noip-free-v6', 'noip-v6', 'route53-v6'];

	/** @return array<string,string> */
	public static function labels(): array {
		return self::LABELS;
	}

	public static function known(string $type): bool {
		return isset(self::LABELS[$type]);
	}

	public static function label(string $type): string {
		return self::LABELS[$type] ?? $type;
	}

	public static function custom(string $type): bool {
		return $type === 'custom' || $type === 'custom-v6';
	}

	public static function family(string $type): int {
		return str_ends_with($type, '-v6') || $type === 'azurev6' ? 6 : 4;
	}

	public static function splitDomain(string $type): bool {
		return in_array($type, self::SPLIT, true);
	}

	public static function needsUsername(string $type): bool {
		return !self::custom($type) && !in_array($type, self::NO_USERNAME, true);
	}

	public static function apexHost(string $type): bool {
		return in_array($type, self::APEX, true);
	}

	public static function wildcardHost(string $type): bool {
		return in_array($type, self::WILDCARD_HOST, true);
	}

	public static function updatesOverIpv4(string $type): bool {
		return in_array($type, self::UPDATE_OVER_IPV4, true);
	}

	/** Days after which an unchanged record is sent again when no Max Cache Age is saved. */
	public static function defaultCacheDays(string $type): int {
		return $type === 'dyfi' ? 6 : 25;
	}

	/**
	 * The form fields a service type shows, as the 1.2 edit page switched them. Fields not listed here are always shown.
	 * @return list<string>
	 */
	public static function fields(string $type): array {
		$base = preg_replace('/(-v6|v6)\z/', '', $type) ?? $type;
		$shown = ['username', 'host', 'mx', 'wildcard'];
		$without = static fn(array $names) => array_values(array_diff($shown, $names));
		return match (true) {
			self::custom($type) => ['username', 'resultmatch', 'updateurl', 'requestif', 'curl_ipresolve_v4', 'curl_ssl_verifypeer',
				'maxcacheage'],
			$base === 'azure' => [...$without(['mx', 'wildcard']), 'zoneid', 'ttl'],
			$base === 'cloudflare' => [...$without(['mx', 'wildcard']), 'domainname', 'proxied', 'ttl'],
			$type === 'cloudns' => [...$shown, 'domainname', 'ttl'],
			$base === 'desec' => $without(['username', 'mx']),
			in_array($base, ['digitalocean', 'gandi-livedns', 'yandex'], true) => [...$without(['username', 'mx', 'wildcard']), 'domainname', 'ttl'],
			$base === 'dnsimple' => [...$shown, 'curl_ssl_verifypeer', 'zoneid', 'ttl'],
			in_array($base, ['domeneshop', 'dreamhost', 'dyfi', 'nicru', 'strato', 'dnsmadeeasy'], true) => $without(['mx', 'wildcard']),
			in_array($base, ['godaddy', 'linode', 'luadns', 'name.com', 'onecom', 'porkbun'], true) => [...$without(['mx', 'wildcard']), 'domainname', 'ttl'],
			in_array($base, ['gratisdns', 'hover', 'namecheap'], true) => [...$shown, 'domainname'],
			$base === 'mythicbeasts' => [...$without(['mx', 'wildcard']), 'domainname'],
			$base === 'route53' => [...$without(['mx', 'wildcard']), 'curl_ssl_verifypeer', 'zoneid', 'ttl'],
			default => $shown,
		};
	}

	public static function provider(string $type): Provider {
		if (!self::known($type)) {
			throw new InvalidArgumentException('The Dynamic DNS service provided is not supported.');
		}
		$base = preg_replace('/(-v6|v6)\z/', '', $type) ?? $type;
		return match ($base) {
			'custom' => new CustomProvider(),
			'azure' => new AzureProvider(),
			'cloudflare' => new CloudflareProvider(),
			'cloudns' => new ClouDnsProvider(),
			'digitalocean' => new DigitalOceanProvider(),
			'dnsimple' => new DnsimpleProvider(),
			'dreamhost' => new DreamHostProvider(),
			'gandi-livedns' => new GandiProvider(),
			'godaddy' => new GoDaddyProvider(),
			'hover' => new HoverProvider(),
			'linode' => new LinodeProvider(),
			'luadns' => new LuaDnsProvider(),
			'mythicbeasts' => new MythicBeastsProvider(),
			'name.com' => new NameComProvider(),
			'ods' => new OdsProvider(),
			'onecom' => new OneComProvider(),
			'porkbun' => new PorkbunProvider(),
			'route53' => new Route53Provider(),
			'yandex' => new YandexProvider(),
			default => new UrlProvider(),
		};
	}

	/**
	 * Free accounts that expect a visible change are first sent a placeholder address on a forced update, as 1.2.
	 */
	public static function placeholder(string $type): ?string {
		return match ($type) {
			'noip-free' => '192.168.1.1',
			'noip-free-v6' => 'fd00:d::1',
			'porkbun' => '127.0.0.1',
			'porkbun-v6' => 'fd00:d::1',
			default => null,
		};
	}
}
