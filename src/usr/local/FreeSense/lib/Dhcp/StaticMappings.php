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

/** The bounded reservation catalog of one interface. The configuration store owns locking and writes. */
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

	public static function checkAddress(string $address, string $network, array $reserved, ?AddressPool $pool): void {
		if (!LanAddress::isHostOnNetwork($address, $network) || in_array($address, $reserved, true)) {
			throw new InvalidField('address', 'Choose a usable host of the interface subnet outside the interface, router and DNS server addresses.');
		}
		$pool?->exclude($address, 'address');
	}

	public static function checkAddresses(array $rows, string $network, array $reserved, ?AddressPool $pool): void {
		foreach ($rows as $row) {
			if ($row->address === null) { continue; }
			self::checkAddress($row->address, $network, $reserved, $pool);
		}
	}

	public static function interfaceAddresses(DOMDocument $doc): array {
		$addresses = array_column(\FreeSense\Network\VirtualIp\VirtualIps::choices($doc, null, 4), 'address');
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/ipaddr') as $node) {
			$addresses[] = $node->textContent;
		}
		return $addresses;
	}

	public static function snapshot(DOMDocument $doc, string $role): array {
		$settings = ScopeSettings::fromDocument($doc, $role);
		$draft = ScopeSettings::draft($doc, $role, $settings);
		return ['interface'=>$role, 'revision'=>$draft['revision'],
			'mappings'=>array_values(array_map(static fn(StaticMapping $row): array => $row->fields(), $settings->reservations))];
	}

	public static function change(DOMDocument $doc, string $role, string $revision, ?string $id, ?array $values, bool $mayCustom = false): array {
		$settings = ScopeSettings::fromDocument($doc, $role);
		$draft = ScopeSettings::draft($doc, $role, $settings);
		if (!hash_equals($draft['revision'], $revision)) { throw new DomainException('The DHCP settings of this interface changed. Refresh the mapping.'); }
		$xpath = new DOMXPath($doc);
		$old = null;
		if ($id !== null) {
			if (!isset($settings->reservations[$id])) { throw new InvalidField('id', 'The selected mapping no longer exists.'); }
			foreach ($xpath->query("/freesense/dhcpd/$role/staticmap") as $map) {
				if ($xpath->evaluate('string(id)', $map) === $id) { $old = $map; break; }
			}
		}
		if ($values === null) {
			if ($old === null) { throw new InvalidField('id', 'Choose a mapping to remove.'); }
			$old->remove();
		} else {
			if ($id === null && !isset(ServerInterfaces::offered($doc)[$role])) {
				throw new InvalidField('mac', 'The DHCP server needs an enabled internal interface with a static IPv4 subnet.');
			}
			if ($id === null && count($settings->reservations) >= StaticMapping::MAX_ROWS) {
				throw new InvalidField('mac', 'The static mapping limit of this interface has been reached.');
			}
			$kept = $id === null ? [] : $settings->reservations[$id]->options;
			if (!$mayCustom && ScopeOptions::changesCustom($kept, $values)) {
				throw new InvalidField('customKeaConfig', 'Changing the custom Kea configuration requires the DHCP custom configuration privilege.');
			}
			$id ??= bin2hex(random_bytes(16));
			// An option the request omits keeps its saved value.
			$row = StaticMapping::fromFields($id, $values + $kept);
			if (isset($settings->options['staticArp']) && $row->mac !== null && $row->address === null) {
				throw new InvalidField('address', 'Static ARP is enabled on this interface: enter an IP address.');
			}
			if ($row->address !== null) {
				[$address, $prefix] = InterfaceBinding::forRole($doc, $role)->configuredStaticIpv4();
				$reserved = [...self::interfaceAddresses($doc), $settings->gateway, ...Scope::dnsServers($doc, $settings, $address)];
				$pools = array_map(static fn(array $range): AddressPool => AddressPool::between($range[0], $range[1], $address, $prefix), $settings->ranges());
				foreach ($pools === [] ? [null] : $pools as $pool) {
					self::checkAddresses([$row], LanAddress::network("$address/$prefix"), $reserved, $pool);
				}
			}
			$rows = $settings->reservations;
			$rows[$id] = $row;
			self::checkUnique($rows);
			$node = $doc->createElement('staticmap');
			$row->writeTo($node);
			if ($old !== null) { $old->replaceWith($node); }
			else { ScopeSettings::element($doc, $role)->appendChild($node); }
		}
		\FreeSense\Dns\DhcpRegistration::records($doc, []);
		$updated = ScopeSettings::draft($doc, $role);
		return ['revision'=>$updated['revision'], 'id'=>$id];
	}
}
