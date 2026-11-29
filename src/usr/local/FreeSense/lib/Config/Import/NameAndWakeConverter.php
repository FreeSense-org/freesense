<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use DOMXPath;
use FreeSense\Config\RecordList;
use FreeSense\Dns\Forwarder\ForwarderOverrides;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\DynamicDns\DynamicDnsClient;
use FreeSense\DynamicDns\ProviderCatalog;
use FreeSense\DynamicDns\RecordRules;
use FreeSense\DynamicDns\Rfc2136Clients;
use FreeSense\WakeOnLan\WakeDevices;

/**
 * The 1.2 DNS Forwarder (`dnsmasq`), Dynamic DNS (`dyndnses`, `dnsupdates`, `checkipservices`) and Wake-on-LAN (`wol`)
 * settings. The elements keep their form; an entry 2.0 could not use is left out and named. The forwarder never answers on
 * more addresses than in 1.2: selected interfaces stay selected even when none of them exists any more.
 */
final class NameAndWakeConverter implements SectionConverter {
	public function sections(): array {
		return ['dnsmasq', 'dyndnses', 'dnsupdates', 'checkipservices', 'wol'];
	}

	public function convert(ImportContext $context): void {
		$this->forwarder($context);
		$interfaces = $this->interfaces($context);
		$this->records($context, 'dyndnses', 'dyndns', 'Dynamic DNS client', fn(array $fields): ?string => self::dynamicDns($fields, $interfaces));
		$this->records($context, 'dnsupdates', 'dnsupdate', 'DNS update (RFC 2136) client', fn(array $fields): ?string => self::rfc2136($fields, $interfaces));
		$this->records($context, 'checkipservices', 'checkipservice', 'Check IP service',
			static fn(array $fields): ?string => RecordRules::url(trim($fields['url'] ?? '')) ? null : 'its URL is not a valid http or https address');
		$source = $context->section('checkipservices');
		if ($source !== null && ImportContext::has($source, 'disable_factory_default')) {
			$context->element($context->targetSection('checkipservices'), 'disable_factory_default');
		}
		$assigned = [];
		foreach (ImportContext::children($context->targetSection('interfaces')) as $interface) $assigned[$interface->tagName] = true;
		$this->records($context, 'wol', 'wolentry', 'Wake-on-LAN entry', static function (array $fields) use ($assigned): ?string {
			if (!isset($assigned[trim($fields['interface'] ?? '')])) return 'its interface is not imported';
			return preg_match('/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/', WakeDevices::normalizeMac($fields['mac'] ?? '')) === 1
				? null : 'its MAC address is not valid';
		});
	}

	/** @return array<string,true> the names a client may monitor: assigned interfaces and gateway groups */
	private function interfaces(ImportContext $context): array {
		$names = [];
		foreach (ImportContext::children($context->targetSection('interfaces')) as $interface) $names[$interface->tagName] = true;
		foreach ($context->entries('gateways/gateway_group') as $group) $names[ImportContext::text($group, 'name')] = true;
		return $names;
	}

	/** @param callable(array<string,string>):?string $problem why an entry cannot be used, or null */
	private function records(ImportContext $context, string $section, string $tag, string $label, callable $problem): void {
		foreach ($context->entries("$section/$tag") as $number => $entry) {
			if (!ImportContext::populated($entry)) continue;
			$fields = RecordList::fields($entry);
			$reason = $problem($fields);
			if ($reason !== null) {
				$name = '';
				foreach (['name', 'host', 'descr', 'mac', 'url'] as $field) {
					if (($name = trim($fields[$field] ?? '')) !== '') break;
				}
				$context->unsupported("$label " . ($name === '' ? 'entry ' . ($number + 1) : '"' . ImportContext::plain($name, 60) . '"')
					. " is not applied: $reason.");
				continue;
			}
			$context->targetSection($section)->appendChild($context->target->importNode($entry, true));
		}
	}

	/** @param array<string,string> $fields @param array<string,true> $interfaces */
	private static function dynamicDns(array $fields, array $interfaces): ?string {
		$type = trim($fields['type'] ?? '');
		if (!ProviderCatalog::known($type)) return 'its service type is not available';
		if (!isset($interfaces[DynamicDnsClient::bare(trim($fields['interface'] ?? ''))])) return 'its interface or gateway group is not imported';
		if (ProviderCatalog::custom($type) && !RecordRules::url(trim($fields['updateurl'] ?? ''))) return 'its Update URL is not a valid http or https address';
		return null;
	}

	/** @param array<string,string> $fields @param array<string,true> $interfaces */
	private static function rfc2136(array $fields, array $interfaces): ?string {
		if (!RecordRules::domain(trim($fields['host'] ?? ''))) return 'its host name is not valid';
		foreach (['zone', 'keyname'] as $name) {
			if (trim($fields[$name] ?? '') !== '' && !RecordRules::domain(trim($fields[$name]))) return "its $name is not valid";
		}
		if (preg_match('/["\\\\\r\n]/', trim($fields['keydata'] ?? '')) === 1) return 'its key holds a character that cannot be used';
		if (!isset(Rfc2136Clients::ALGORITHMS[$fields['keyalgorithm'] ?? ''] ) && ($fields['keyalgorithm'] ?? '') !== '') return 'its key algorithm is not known';
		if (trim($fields['server'] ?? '') !== '' && !Rfc2136Clients::validServer(trim($fields['server']))) return 'its server is not valid';
		if (preg_match('/\A[0-9]{0,10}\z/', trim($fields['ttl'] ?? '')) !== 1) return 'its TTL is not a number';
		return isset($interfaces[DynamicDnsClient::bare(trim($fields['interface'] ?? ''))]) ? null : 'its interface or gateway group is not imported';
	}

	private function forwarder(ImportContext $context): void {
		$source = $context->section('dnsmasq');
		if ($source === null || !ImportContext::populated($source)) return;
		$copy = $context->target->documentElement->appendChild($context->target->importNode($source, true));
		$enabled = ImportContext::has($copy, 'enable');
		$remove = static function (string $name) use ($copy): void {
			foreach (ImportContext::children($copy, $name) as $child) $child->remove();
		};
		$off = static function (string $reason) use ($context, $remove): void {
			$remove('enable');
			$context->lost(ImportContext::FEATURE, "DNS Forwarder: $reason It is imported switched off; check Services > DNS Forwarder.");
		};
		foreach (ImportContext::children($copy, 'hosts') as $host) {
			$domain = ImportContext::text($host, 'domain');
			if (!ForwarderOverrides::domainName($domain) || filter_var(ImportContext::text($host, 'ip'), FILTER_VALIDATE_IP) === false) {
				if (ImportContext::populated($host)) {
					$context->unsupported('DNS Forwarder host override "' . ImportContext::plain(ImportContext::text($host, 'host') . '.' . $domain, 80)
						. '" is not applied: its domain or IP address is not valid.');
				}
				$host->remove();
			}
		}
		foreach (ImportContext::children($copy, 'domainoverrides') as $override) {
			$domain = ImportContext::text($override, 'domain');
			[$ip, $from] = array_pad(explode('@', ImportContext::text($override, 'ip'), 2), 2, '');
			if (preg_match('/\A[A-Za-z0-9_.-]{1,253}\z/', $domain) !== 1 || !ForwarderOverrides::server($ip)
				|| ($from !== '' && filter_var($from, FILTER_VALIDATE_IP) === false)) {
				if (ImportContext::populated($override)) {
					$context->unsupported('DNS Forwarder domain override "' . ImportContext::plain($domain, 80) . '" is not applied: its server is not valid.');
				}
				$override->remove();
			}
		}
		if (ImportContext::has($copy, 'regdhcp') && $enabled) {
			$context->note('The DNS Forwarder registered dynamic DHCP leases only with the ISC DHCP server; 2.0 uses Kea and registers '
				. 'static mappings there, not dynamic leases.');
		}
		$custom = ImportContext::text($copy, 'custom_options');
		if ($custom !== '' && base64_decode($custom, true) === false) {
			$remove('custom_options');
			$off('its custom options cannot be read.');
			return;
		}
		$port = ImportContext::text($copy, 'port');
		if ($port !== '' && (preg_match('/\A[1-9][0-9]{0,4}\z/', $port) !== 1 || (int)$port > 65535)) {
			$remove('port');
			$off('its listen port is not valid.');
			return;
		}
		if (!$enabled) return;
		if (($port === '' || $port === '53') && (new DOMXPath($context->target))->query('/freesense/unbound/enable')->length > 0) {
			$off('the DNS Resolver is enabled on the same port.');
			return;
		}
		$entries = array_filter(explode(',', ImportContext::text($copy, 'interface')));
		if (array_any($entries, static fn(string $entry): bool => !ResolverInterfaces::valid(trim($entry)))) {
			$context->note('Some DNS Forwarder listen entries do not exist in 2.0; it listens on the others, or only on the firewall itself.');
		}
		if ($custom !== '') $context->warn('DNS Forwarder custom options are imported as written; check them under Services > DNS Forwarder.');
	}
}
