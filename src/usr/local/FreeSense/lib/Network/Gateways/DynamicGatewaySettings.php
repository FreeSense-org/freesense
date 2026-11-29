<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Interfaces\InterfaceBinding;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * Monitor settings of the built-in dynamic gateways (WAN_DHCP6, OPT1_SLAAC, WAN_6RD, WAN_6TO4, ...), stored as 1.2 stored them:
 * a `gateways/gateway_item` with the gateway's name, `gateway` = `dynamic`, its interface and `ipprotocol` inet6, and the 1.2
 * monitor element names (`monitor_disable` where 2.0 rows say `monitor_disabled`). A 1.2 import keeps its items; saving touches
 * only the item of that name.
 *
 * The WAN's own static gateway (`wan4`, `wan6`) keeps the same settings the same way, in the 1.2 item whose `gateway` is its
 * address. There is one per family, so it is found by interface and family and follows a changed address. Pure DOM.
 */
final class DynamicGatewaySettings {
	/** 2.0 row key => 1.2 element name, where they differ. */
	private const array RENAMED = ['monitor_disabled' => 'monitor_disable'];

	/** @return array<string,mixed> the saved monitor settings in 2.0 row keys (only the keys that are set) */
	public static function read(DOMDocument $doc, string $name): array {
		return self::row(self::item($doc, $name));
	}

	/** @return array<string,mixed> the saved settings of the static WAN gateway of a family */
	public static function wan(DOMDocument $doc, int $family): array {
		return self::row(self::wanItem($doc, $family));
	}

	/** @return array<string,mixed> */
	private static function row(?DOMElement $item): array {
		if ($item === null) {
			return [];
		}
		$row = [];
		$weight = XmlFields::child($item, 'weight');
		if ($weight !== null && preg_match('/\A(?:[2-9]|[12][0-9]|30)\z/D', XmlFields::text($weight)) === 1) {
			$row['weight'] = (int)XmlFields::text($weight);
		}
		foreach (GatewayMonitorSettings::KEYS as $key) {
			$node = XmlFields::child($item, self::RENAMED[$key] ?? $key);
			if ($node === null) {
				continue;
			}
			$text = XmlFields::text($node);
			if (in_array($key, GatewayMonitorSettings::FLAGS, true)) {
				$row[$key] = true;
			} elseif (isset(GatewayMonitorSettings::LIMITS[$key])) {
				if (preg_match('/\A(?:0|[1-9][0-9]{0,8})\z/D', $text) === 1) {
					$row[$key] = (int)$text;
				}
			} elseif ($key === 'monitor') {
				if ($text !== '' && $text !== 'dynamic' && filter_var($text, FILTER_VALIDATE_IP) !== false) {
					$row[$key] = $text;
				}
			} elseif ($text !== '') {
				$row[$key] = $text;
			}
		}
		$description = XmlFields::child($item, 'descr');
		if ($description !== null && XmlFields::text($description) !== '') {
			$row['description'] = XmlFields::text($description);
		}
		return $row;
	}

	/**
	 * Store the validated monitor settings of one dynamic gateway (GatewayMonitorSettings::row output, 2.0 keys).
	 * @param array<string,mixed> $settings
	 */
	public static function save(DOMDocument $doc, string $name, string $role, array $settings, string $description = '', int $family = 6): void {
		$item = self::item($doc, $name);
		// A new item takes an automatic name; a saved one may carry the operator's.
		if (!InterfaceBinding::validRole($role) || preg_match('/\A[A-Za-z0-9_]{1,31}\z/D', $name) !== 1
			|| ($item === null && preg_match('/_(?:DHCP|PPPOE|PPTP|L2TP|PPP|DHCP6|SLAAC|6RD|6TO4)\z/D', $name) !== 1)) {
			throw new InvalidArgumentException('Invalid dynamic gateway.');
		}
		$item ??= self::create($doc, $role, 'dynamic', $name, $family);
		self::write($doc, $item, $settings, $description);
	}

	/**
	 * Store the validated monitor settings of the static WAN gateway. The weight is left as it is.
	 * @param array<string,mixed> $settings
	 */
	public static function saveWan(DOMDocument $doc, string $address, array $settings, string $description = ''): void {
		if (filter_var($address, FILTER_VALIDATE_IP) === false) {
			throw new InvalidArgumentException('Invalid WAN gateway.');
		}
		$family = str_contains($address, ':') ? 6 : 4;
		$item = self::wanItem($doc, $family) ?? self::create($doc, 'wan', $address, $family === 4 ? 'WANGW' : 'WANGW6', $family);
		XmlFields::child($item, 'gateway')->textContent = $address;
		self::write($doc, $item, $settings, $description);
	}

	private static function create(DOMDocument $doc, string $role, string $gateway, string $name, int $family): DOMElement {
		$section = (new DOMXPath($doc))->query('/freesense/gateways')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('gateways'));
		$item = $section->appendChild($doc->createElement('gateway_item'));
		foreach (['interface' => $role, 'gateway' => $gateway, 'name' => $name, 'ipprotocol' => $family === 4 ? 'inet' : 'inet6'] as $key => $value) {
			$item->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($value));
		}
		return $item;
	}

	/** @param array<string,mixed> $settings */
	private static function write(DOMDocument $doc, DOMElement $item, array $settings, string $description): void {
		foreach ([...GatewayMonitorSettings::KEYS, 'descr'] as $key) {
			$element = $key === 'descr' ? 'descr' : (self::RENAMED[$key] ?? $key);
			$value = $key === 'descr' ? ($description === '' ? null : $description) : ($settings[$key] ?? null);
			$current = XmlFields::child($item, $element);
			if ($value === null || $value === false || $value === '') {
				$current?->parentNode?->removeChild($current);
				continue;
			}
			$text = $value === true ? '' : (string)$value;
			if ($current === null) {
				$current = $item->appendChild($doc->createElement($element));
			}
			$current->textContent = $text;
		}
	}

	private static function wanItem(DOMDocument $doc, int $family): ?DOMElement {
		foreach ((new DOMXPath($doc))->query('/freesense/gateways/gateway_item[interface="wan"]') as $item) {
			$gateway = $item instanceof DOMElement ? XmlFields::child($item, 'gateway') : null;
			if ($gateway === null || filter_var(XmlFields::text($gateway), FILTER_VALIDATE_IP) === false) {
				continue;
			}
			$protocol = XmlFields::child($item, 'ipprotocol');
			if (($protocol !== null && XmlFields::text($protocol) === 'inet6' ? 6 : 4) === $family) {
				return $item;
			}
		}
		return null;
	}

	private static function item(DOMDocument $doc, string $name): ?DOMElement {
		foreach ((new DOMXPath($doc))->query('/freesense/gateways/gateway_item') as $item) {
			if ($item instanceof DOMElement && XmlFields::text(XmlFields::child($item, 'name') ?? $item->ownerDocument->createElement('x')) === $name
				&& in_array(XmlFields::text(XmlFields::child($item, 'gateway') ?? $item->ownerDocument->createElement('x')), ['dynamic', ''], true)) {
				return $item;
			}
		}
		return null;
	}
}
