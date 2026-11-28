<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\IpLiteral;
use DOMDocument;
use DOMXPath;
use InvalidArgumentException;

/* Explicit static two-link IPv6 ownership. Native addresses and routing remain independent of IPv4. */
final readonly class StaticIpv6 {
	/** @param bool $defaultSelected a selected default gateway (System > Routing > Gateways) owns the IPv6 default route */
	private function __construct(public string $lanDevice, public string $lan, public string $wanDevice,
		public string $wan, public string $gateway, public bool $defaultSelected = false) {}

	private static function routed(string $host): string {
		$literal = IpLiteral::parse($host);
		if ($literal?->version() !== 6 || $literal->prefix !== null) {
			throw new InvalidArgumentException('A routed IPv6 address is required.');
		}
		$bytes = inet_pton($host);
		if (!$literal->isRoutedIpv6()) {
			throw new InvalidArgumentException('Use a global-unicast or unique-local IPv6 prefix.');
		}
		return $bytes;
	}

	public static function network(string $host): string {
		return inet_ntop(substr(self::routed($host), 0, 8) . str_repeat("\0", 8)) . '/64';
	}

	private static function host(string $cidr): string {
		if (!IpLiteral::parse($cidr)?->isRoutedHost64()) {
			throw new InvalidArgumentException('Select a unicast host in a static /64.');
		}
		return inet_ntop(inet_pton(explode('/', $cidr, 2)[0]));
	}

	private static function selection(DOMDocument $doc, string $lan, string $wan, string $gateway): self {
		$inside = InterfaceBinding::forRole($doc, 'lan')->device;
		$outside = InterfaceBinding::forRole($doc, 'wan')->device;
		$lan = self::host($lan);
		$wan = self::host($wan);
		if (self::network($lan) === self::network($wan)) {
			throw new InvalidArgumentException('IPv6 requires separate LAN and WAN networks.');
		}
		return new self($inside, $lan, $outside, $wan, self::gatewayFor($wan, $gateway));
	}

	/** Verify a numeric gateway before assigning its outgoing WAN scope. */
	public static function gatewayFor(string $wan, string $gateway): string {
		$literal = IpLiteral::parse($gateway);
		if (!$literal?->isIpv6Gateway()) {
			throw new InvalidArgumentException('Enter an IPv6 gateway address.');
		}
		$wanBytes = self::routed($wan);
		$gateway = inet_ntop(inet_pton($gateway));
		if (inet_pton($gateway) === $wanBytes || ($literal->isRoutedIpv6() && self::network($gateway) !== self::network($wan))) {
			throw new InvalidArgumentException('The IPv6 gateway must be another host directly on the WAN.');
		}
		return $gateway;
	}

	public function scopedGateway(): string {
		return str_starts_with($this->gateway, 'fe80:') ? "$this->gateway%$this->wanDevice" : $this->gateway;
	}

	public static function fromDocument(DOMDocument $doc): ?self {
		$path = new DOMXPath($doc);
		$sections = $path->query('/*/*[local-name()="routing6"]');
		if ($sections->length === 0) {
			return null;
		}
		$section = $sections->item(0);
		$enable = $section->firstElementChild;
		if ($sections->length !== 1 || $section->namespaceURI !== null || $section->hasAttributes()
			|| $section->childElementCount !== 1 || $enable->tagName !== 'enable' || $enable->namespaceURI !== null
			|| $enable->hasAttributes() || $enable->hasChildNodes() || trim($section->textContent) !== '') {
			throw new InvalidArgumentException('Invalid static IPv6 routing ownership.');
		}
		self::checkFields($path);
		$lan = InterfaceBinding::forRole($doc, 'lan');
		$wan = InterfaceBinding::forRole($doc, 'wan');
		$settings = self::selection($doc, $lan->field('ipaddrv6') . '/' . $lan->field('subnetv6'),
			$wan->field('ipaddrv6') . '/' . $wan->field('subnetv6'), $wan->field('upstream6') ?? '');
		return DefaultGatewaySelection::owned($doc, 6) === null ? $settings
			: new self($settings->lanDevice, $settings->lan, $settings->wanDevice, $settings->wan, $settings->gateway, true);
	}

	private static function checkFields(DOMXPath $path): void {
		// A selection naming a 2.0 gateway or group coexists (the default route then follows it); any other name is refused.
		DefaultGatewaySelection::owned($path->document, 6);
		$fields = $path->query('/freesense/interfaces/*/*[local-name()="ipaddrv6" or local-name()="subnetv6" '
			. 'or local-name()="upstream6" or local-name()="gatewayv6" or starts-with(local-name(),"track6") or starts-with(local-name(),"dhcp6")]');
		foreach ($fields as $field) {
			$role = $field->parentNode->nodeName;
			if (!in_array($role, ['lan', 'wan'], true) || $field->namespaceURI !== null || $field->hasAttributes()
				|| $field->childElementCount !== 0 || !in_array($field->tagName, ['ipaddrv6', 'subnetv6', 'upstream6'], true)
				|| ($field->tagName === 'upstream6' && $role !== 'wan')) {
				throw new InvalidArgumentException('Another IPv6 interface or gateway configuration is present.');
			}
		}
	}

	/** Remove the draft fields of a validated owned configuration, preserving the remaining document. */
	public static function clear(DOMDocument $doc): void {
		if (self::fromDocument($doc) === null) {
			return;
		}
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/routing6 | /freesense/interfaces/lan/*[self::ipaddrv6 or self::subnetv6] '
			. '| /freesense/interfaces/wan/*[self::ipaddrv6 or self::subnetv6 or self::upstream6]') as $field) {
			$field->parentNode->removeChild($field);
		}
	}

	/** Edit an already locked configuration document, after checking ownership of existing values. */
	public static function save(DOMDocument $doc, string $lan, string $wan, string $gateway): void {
		$old = self::fromDocument($doc);
		$path = new DOMXPath($doc);
		self::checkFields($path);
		if ($old === null && $path->query('/freesense/interfaces/*/*[self::ipaddrv6 or self::subnetv6 or self::upstream6]')->length !== 0) {
			throw new InvalidArgumentException('Existing IPv6 settings belong to another configuration owner.');
		}
		$settings = self::selection($doc, $lan, $wan, $gateway);
		if ($old === null) {
			$doc->documentElement->appendChild($doc->createElement('routing6'))->appendChild($doc->createElement('enable'));
		}
		foreach (['lan' => $settings->lan, 'wan' => $settings->wan] as $role => $address) {
			$node = $path->query("/freesense/interfaces/$role")->item(0);
			$values = ['ipaddrv6' => $address, 'subnetv6' => '64'];
			if ($role === 'wan') {
				$values['upstream6'] = $settings->gateway;
			}
			foreach ($values as $name => $value) {
				$field = $path->query($name, $node)->item(0) ?? $node->appendChild($doc->createElement($name));
				$field->textContent = $value;
			}
		}
	}
}
