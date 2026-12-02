<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use DOMDocument;
use FreeSense\System\GeneralApply;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\System\DnsServerEntry;
use FreeSense\System\GeneralSettings;
use FreeSense\System\GeneralSettingsWriter;
use InvalidArgumentException;

/** A managed controller can claim only plain, ordered System DNS addresses and the WAN override flag. */
final class NodeDnsTemplate {
	public static function release(DOMDocument $doc): void { TemplateReceipt::release($doc,'fleetdns'); }

	private static function fields(DOMElement $system): array {
		$fields = [];
		foreach ($system->childNodes as $field) {
			if ($field instanceof DOMElement && preg_match('/\A(?:dnsserver|dnsallowoverride|dns[0-9]+(?:gw|host))\z/',$field->tagName)) $fields[] = $field;
		}
		return $fields;
	}

	public static function snapshot(DOMDocument $doc, string $node): array {
		$xp = new DOMXPath($doc);
		$systems = $xp->query('/freesense/system');
		if ($systems->length !== 1) throw new DomainException('The local System configuration is ambiguous.');
		$servers = [];
		$conflict = false;
		$fields = self::fields($systems->item(0));
		$seen = [];
		foreach ($fields as $field) {
			$value = trim($field->textContent);
			$tag = $field->tagName;
			if ($field->attributes->length || $field->childElementCount || ($tag !== 'dnsserver' && isset($seen[$tag]))) $conflict = true;
			$seen[$tag] = true;
			if ($tag === 'dnsserver') {
				$address = filter_var($value,FILTER_VALIDATE_IP) ? inet_ntop(inet_pton($value)) : null;
				if ($address === null || in_array($address,$servers,true) || count($servers) >= GeneralSettings::MAX_DNS_SERVERS) $conflict = true;
				else $servers[] = $address;
			} elseif ($tag === 'dnsallowoverride' ? $value !== '' : (!str_ends_with($tag,'gw') || !in_array($value,['','none'],true))) {
				$conflict = true;
			}
		}
		foreach (array_keys($seen) as $tag) {
			if (preg_match('/\Adns([0-9]+)(?:gw|host)\z/',$tag,$m) && ((string)(int)$m[1] !== $m[1] || (int)$m[1] < 1 || (int)$m[1] > count($servers))) $conflict = true;
		}
		return ['dnsservers'=>$servers,'dnsallowoverride'=>isset($seen['dnsallowoverride'])] + TemplateReceipt::observation($doc,$node,'fleetdns',$fields,$conflict);
	}

	public static function apply(DOMDocument $doc, string $node, array $body): array {
		$keys = array_keys($body);
		sort($keys);
		if ($keys !== ['dnsallowoverride','dnsservers','operation','revision','template'] || !is_bool($body['dnsallowoverride'])
			|| !is_array($body['dnsservers']) || !array_is_list($body['dnsservers']) || !$body['dnsservers']
			|| count($body['dnsservers']) > GeneralSettings::MAX_DNS_SERVERS) throw new InvalidArgumentException('Invalid Fleet DNS request.');
		$servers = [];
		foreach ($body['dnsservers'] as $address) {
			if (!is_string($address) || !filter_var($address,FILTER_VALIDATE_IP)) throw new InvalidArgumentException('Invalid DNS address.');
			$canonical = inet_ntop(inet_pton($address));
			if (isset($servers[$canonical])) throw new InvalidArgumentException('Duplicate DNS address.');
			$servers[$canonical] = new DnsServerEntry($canonical);
		}
		$prior = self::snapshot($doc,$node);
		$request = TemplateReceipt::authorize($doc,'fleetdns',$prior,$body);
		if ($request === null) return $prior;
		$system = (new DOMXPath($doc))->query('/freesense/system')->item(0);
		(new GeneralSettingsWriter())->writeDns($doc,$system,array_values($servers),$body['dnsallowoverride']);
		TemplateReceipt::record($doc,$node,'fleetdns',self::fields($system),$body,$request);
		return self::snapshot($doc,$node);
	}

	/** The caller holds the configuration writer lock throughout authorization, native readback and rollback. */
	public static function commit(DOMDocument $doc, string $before, Closure $save, string $node, array $body, ?Closure $resolver = null): array {
		$resolver ??= static fn(DOMDocument $config): bool => (new GeneralApply())->resolverFile($config,GeneralSettings::fromDocument($config))->ok;
		return TemplateReceipt::commit($doc,$before,$save,static fn(): array => self::apply($doc,$node,$body),$resolver);
	}
}
