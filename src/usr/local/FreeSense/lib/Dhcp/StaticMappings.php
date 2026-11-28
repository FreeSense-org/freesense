<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Validation\InvalidField;

/** The bounded LAN reservation catalog. The configuration store owns locking and writes. */
final class StaticMappings {
	public static function checkUnique(array $rows): void {
		$seen = [];
		foreach ($rows as $row) {
			foreach (['mac', 'clientId', 'address'] as $name) {
				$value = $row->$name;
				if ($value === null) { continue; }
				if (isset($seen[$name][$value])) { throw new InvalidField($name, 'Another static mapping already uses this value.'); }
				$seen[$name][$value] = true;
			}
		}
	}

	public static function checkAddress(string $address, string $network, array $reserved, ?LanPool $pool): void {
		if (!LanAddress::isHostOnNetwork($address, $network) || in_array($address, $reserved, true)) {
			throw new InvalidField('address', 'Choose a usable LAN host outside the interface, router and DNS server addresses.');
		}
		$pool?->exclude($address, 'address');
	}

	public static function checkAddresses(array $rows, string $network, array $reserved, ?LanPool $pool): void {
		foreach ($rows as $row) {
			if ($row->address === null) { continue; }
			self::checkAddress($row->address, $network, $reserved, $pool);
		}
	}

	public static function interfaceAddresses(DOMDocument $doc): array {
		$addresses = array_column(\FreeSense\Network\VirtualIp\VirtualIps::choices($doc, 'lan', 4), 'address');
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/ipaddr') as $node) {
			$addresses[] = $node->textContent;
		}
		return $addresses;
	}

	public static function snapshot(DOMDocument $doc): array {
		$settings = LanSettings::fromDocument($doc);
		$draft = LanSettings::draft($doc, $settings);
		return ['revision'=>$draft['revision'], 'mappings'=>array_values(array_map(static fn(StaticMapping $row): array => $row->fields(), $settings->reservations))];
	}

	public static function change(DOMDocument $doc, string $revision, ?string $id, ?array $values): array {
		$settings = LanSettings::fromDocument($doc);
		$draft = LanSettings::draft($doc, $settings);
		if (!hash_equals($draft['revision'], $revision)) { throw new DomainException('The LAN DHCP settings changed. Refresh the mapping.'); }
		$xpath = new DOMXPath($doc);
		$old = null;
		if ($id !== null) {
			if (!isset($settings->reservations[$id])) { throw new InvalidField('id', 'The selected mapping no longer exists.'); }
			foreach ($xpath->query('/freesense/dhcpd/lan/staticmap') as $map) {
				if ($xpath->evaluate('string(id)', $map) === $id) { $old = $map; break; }
			}
		}
		if ($values === null) {
			if ($old === null) { throw new InvalidField('id', 'Choose a mapping to remove.'); }
			$old->remove();
		} else {
			if ($id === null && count($settings->reservations) >= StaticMapping::MAX_ROWS) { throw new InvalidField('mac', 'The LAN static mapping limit has been reached.'); }
			$id ??= bin2hex(random_bytes(16));
			$row = StaticMapping::fromFields($id, $values);
			if ($row->address !== null) {
				[$lan, $prefix] = InterfaceBinding::forRole($doc, 'lan')->configuredStaticIpv4();
				$pool = $settings->from === null && $settings->to === null ? null : LanPool::between($settings->from, $settings->to, $lan, $prefix);
				$reserved = [...self::interfaceAddresses($doc), $settings->gateway, ...ServerConfig::dnsServers($doc, $settings, $lan)];
				self::checkAddresses([$row], LanAddress::network("$lan/$prefix"), $reserved, $pool);
			}
			$rows = $settings->reservations;
			$rows[$id] = $row;
			self::checkUnique($rows);
			$node = $doc->createElement('staticmap');
			foreach ($row->fields() as $key=>$value) { $node->appendChild($doc->createElement($key))->textContent = $value; }
			if ($old !== null) { $old->replaceWith($node); }
			else {
				$section = $xpath->query('/freesense/dhcpd')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('dhcpd'));
				$lan = $xpath->query('lan', $section)->item(0) ?? $section->appendChild($doc->createElement('lan'));
				$lan->appendChild($node);
			}
		}
		\FreeSense\Dns\DhcpRegistration::records($doc, []);
		$updated = LanSettings::draft($doc);
		return ['revision'=>$updated['revision'], 'id'=>$id];
	}
}
