<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Dhcp6\DhcpcdConfig;
use FreeSense\Network\Ppp\PppInterface;
use FreeSense\Network\Ppp\PppLinks;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The per-interface page (`/interfaces/settings/edit/<role>`): enable, description and the IPv4 configuration of one
 * interface. IPv4 rules are not repeated here: WAN goes through WanAddress, LAN and OPT through LanAddress::parse and the
 * same overlap rule. Only the named interface record changes; every other part of the configuration stays as saved.
 * IPv4 types of the pinned page that the engine cannot run yet (PPPoE, PPTP, L2TP, PPP) are kept untouched.
 */
final readonly class InterfaceSettings {
	/** The PPP IPv4 modes (`ipaddr` words); PppInterface links the interface to its `ppps/ppp` record (D4, mpd5). */
	public const array LATER_TYPES = ['pppoe', 'pptp', 'l2tp', 'ppp'];
	public const array TYPES = ['none', 'static', 'dhcp', 'keep', ...self::LATER_TYPES];
	/** Reserved Networks options of the pinned page: presence of the element means on. The firewall policy reads them (ReservedNetworks). */
	public const array RESERVED = ['blockpriv', 'blockbogons'];

	public function __construct(private InterfaceAssignments $assignments = new InterfaceAssignments(), private LinkSettings $links = new LinkSettings()) {}

	/** @param array<string,array<string,mixed>> $devices observed ports */
	public function read(DOMDocument $doc, string $role, array $devices): array {
		$element = self::element($doc, $role);
		$path = new DOMXPath($doc);
		$text = static fn(string $name): string => trim($path->evaluate("string(./$name)", $element));
		$device = $text('device') !== '' ? $text('device') : $text('if');
		$link = $devices[$device] ?? [];
		$ipaddr = $text('ipaddr');
		$type = match (true) {
			$ipaddr === '' || $ipaddr === 'none' => 'none',
			$ipaddr === 'dhcp' => 'dhcp',
			in_array($ipaddr, self::LATER_TYPES, true) => $ipaddr,
			default => 'static',
		};
		$ppp = in_array($type, self::LATER_TYPES, true) ? PppInterface::read($doc, $element) : null;
		$upstream = $text('upstream4');
		$ipv6 = trim($path->evaluate("string(./ipaddrv6)", $element));
		$fields = [];
		foreach ($element->childNodes as $child) {
			if ($child instanceof DOMElement) {
				$fields[$child->tagName] = $child->textContent;
			}
		}
		$descr = $text('descr');
		return ['role' => $role, 'label' => $descr !== '' ? $descr : strtoupper($role), 'description' => $descr,
			'device' => $device, 'present' => $link !== [], 'enabled' => $path->evaluate('count(./enable)', $element) > 0 && $path->evaluate('count(./disabled)', $element) === 0.0,
			'lockedEnabled' => in_array($role, ['wan', 'lan'], true),
			'type' => $type, 'laterType' => $type === 'keep' ? $ipaddr : null, 'ppp' => $ppp,
			'pppPortPresent' => $ppp !== null && isset($devices[$ppp['port']]),
			'cidr' => $type === 'static' ? $ipaddr . ($text('subnet') === '' ? '' : '/' . $text('subnet')) : '',
			'gateway' => $type === 'static' && $upstream !== 'dhcp' ? $upstream : '',
			// 1.2 offered the upstream gateway on every static interface; one with a gateway is an uplink (outbound NAT).
			'gatewayEditable' => $role !== 'lan', 'blockpriv' => self::flag($element, 'blockpriv'),
				'blockbogons' => self::flag($element, 'blockbogons'), 'ipv6' =>
				InterfaceAssignments::addressLabel($path, $role, 'ipaddrv6', 'subnetv6'), 'ipv6Mode' => $ipv6 === '' ? 'none' : $ipv6,
			'link' => ['state' => InterfaceAssignments::linkState($link), 'mac' => $link['mac'] ?? '', 'mtu' => $link['mtu'] ?? null,
				'media' => $link['media'] ?? '', 'inet' => $link['inet'] ?? [], 'inet6' => array_values(array_filter($link['inet6'] ?? [],
					static fn(array $address): bool => !in_array('detached', $address['flags'] ?? [], true)))],
			'usage' => $this->assignments->usageOf($doc, $role),
			'linkSettings' => $this->links->view($doc, $element, $role, $device, $link !== []), 'dhcp4' => Dhcp4ClientSettings::read($element),
			'ipv6Settings' => InterfaceIpv6Settings::read($doc, $element), 'ipv6Trackable' => InterfaceIpv6Settings::trackable($doc, $role),
			'ipv6SecretStored' => InterfaceIpv6Settings::secretStored($doc, $element),
			'staticIpv6Owned' => $path->query('/freesense/routing6')->length > 0, 'dhcp6Notes' => self::dhcp6Notes($doc, $role),
			'revision' => hash('sha256', json_encode([$role, $fields], JSON_THROW_ON_ERROR))];
	}

	/**
	 * @param array{descr:string,enable:bool,type:string,cidr:string,gateway:string,blockpriv:bool,blockbogons:bool} $values
	 * @param array<string,array<string,mixed>> $devices observed ports
	 */
	public function save(DOMDocument $doc, string $role, array $values, array $devices, WanAddress $wan): array {
		$element = self::element($doc, $role);
		$current = $this->read($doc, $role, $devices);
		if (!hash_equals($current['revision'], $values['revision'])) {
			throw new DomainException('The interface changed.');
		}
		$this->assignments->checkDescription($doc, $role, $values['descr']);
		$enabled = $values['enable'];
		if ($enabled !== $current['enabled']) {
			if (in_array($role, ['wan', 'lan'], true)) {
				throw new InvalidField('enable', 'WAN and LAN stay enabled: the firewall policy needs them.');
			}
			if (!$enabled) {
				$this->assignments->requireUnused($doc, $role, 'enable');
			}
		}
		$type = $values['type'];
		if (!in_array($type, self::TYPES, true) || ($type === 'keep' && $current['type'] !== 'keep')) {
			throw new InvalidField('type', 'Choose how this interface gets its IPv4 address.');
		}
		if ($type === 'static' || $type === 'dhcp') {
			// Leaving a PPP type uses the PPP link's port again (PppInterface::detach).
			if (!($current['ppp'] !== null ? $current['pppPortPresent'] : $current['present'])) {
				throw new InvalidField('type', 'The network port is not present on this system, so its address cannot be configured now.');
			}
		}
		// Everything is validated before the first write below.
		$device = $current['device'];
		$staged = ConfigurationDocument::parse($doc->saveXML());
		$stagedElement = self::element($staged, $role);
		self::enable($stagedElement, $enabled);
		InterfaceAssignments::put($stagedElement, 'descr', $values['descr']);
		$this->address($staged, $stagedElement, $role, $device, $type, $values, $devices, $wan);
		InterfaceIpv6Settings::save($staged, $stagedElement, $role, $values, $current['ipv6Settings']);
		$this->links->save($staged, $stagedElement, $role, $device, $values, $devices, (string)($values['type6'] ?? ''));
		Dhcp4ClientSettings::save($stagedElement, $values);
		foreach (self::RESERVED as $name) {
			// An unchanged option keeps its element as saved (a 1.2 import may carry text); only a change adds or removes it.
			if ($values[$name] !== $current[$name]) {
				InterfaceAssignments::put($stagedElement, $name, $values[$name] ? '' : null);
			}
		}
		self::replace($doc, $role, $stagedElement);
		PppInterface::copySections($staged, $doc);
		return $this->read($doc, $role, $devices);
	}

	private function address(DOMDocument $doc, DOMElement $element, string $role, string $device, string $type, array $values, array $devices, WanAddress $wan): void {
		if ($type === 'keep') {
			return;
		}
		if (in_array($type, self::LATER_TYPES, true)) {
			if (!array_key_exists('ppp', $values) && PppLinks::text($element, 'ipaddr') === $type) {
				// A save without the PPP section (other fields only) keeps the link as stored.
				return;
			}
			PppInterface::attach($doc, $element, $type, $values['ppp'] ?? [], $values['pppReset'] ?? []);
			return;
		}
		$device = PppInterface::detach($doc, $element) ?? $device;
		if ($type === 'none') {
			foreach (['ipaddr', 'subnet', 'upstream4'] as $name) {
				InterfaceAssignments::put($element, $name, null);
			}
			return;
		}
		// The only interface of a single-interface appliance may have a static address without a gateway (1.2).
		if ($role === 'wan' && !($type === 'static' && trim($values['gateway']) === '' && ApplianceTopology::of($doc)->single)) {
			if ($type === 'static' && trim($values['gateway']) === '') {
				throw new InvalidField('gateway', 'Enter the IPv4 gateway of the WAN link.');
			}
			try {
				$wan->edit($doc, $device, $type === 'dhcp' ? 'dhcp' : $values['cidr'], $type === 'dhcp' ? null : $values['gateway']);
			} catch (InvalidField $error) {
				throw $error;
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($type === 'static' && str_contains($error->getMessage(), 'gateway') ? 'gateway' : 'cidr', $error->getMessage());
			}
			return;
		}
		if (trim($values['gateway']) !== '' && ($role === 'lan' || $type !== 'static')) {
			throw new InvalidField('gateway', 'Only a static WAN or optional interface has an upstream gateway.');
		}
		try {
			[$address, $prefix] = LanAddress::parse($type === 'dhcp' ? 'dhcp' : $values['cidr']);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('cidr', $error->getMessage());
		}
		if ($prefix !== null) {
			$path = new DOMXPath($doc);
			foreach ($path->query('/freesense/interfaces/*[ipaddr][subnet]') as $other) {
				if (!$other instanceof DOMElement || $other->tagName === $role || filter_var($path->evaluate('string(ipaddr)', $other), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
					continue;
				}
				try {
					WanAddress::checkOverlap($address, (int)$prefix, trim($path->evaluate('string(ipaddr)', $other)), (int)$path->evaluate('string(subnet)', $other));
				} catch (InvalidArgumentException) {
					throw new InvalidField('cidr', 'The IPv4 subnet overlaps the subnet of ' . strtoupper($other->tagName) . '.');
				}
			}
		}
		InterfaceAssignments::put($element, 'ipaddr', $address);
		InterfaceAssignments::put($element, 'subnet', $prefix);
		$gateway = trim($values['gateway']);
		if ($gateway !== '') {
			try {
				WanAddress::checkGateway($address, (string)$prefix, $gateway);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField('gateway', $error->getMessage());
			}
		}
		InterfaceAssignments::put($element, 'upstream4', $gateway === '' ? null : $gateway);
	}

	/** @return array<string,string> the DHCPv6 client settings of this interface that are saved but not used, by field */
	private static function dhcp6Notes(DOMDocument $doc, string $role): array {
		$clients = array_values(array_filter(Dhcp6ClientSettings::fromDocument($doc), static fn(Dhcp6ClientSettings $c): bool => $c->role === $role));
		$notes = [];
		foreach ((new DhcpcdConfig($clients))->notes() as $note) {
			$notes[$note['field']] = isset($notes[$note['field']]) ? $notes[$note['field']] . ' ' . $note['reason'] : $note['reason'];
		}
		return $notes;
	}

	private static function flag(DOMElement $element, string $name): bool {
		return (new DOMXPath($element->ownerDocument))->evaluate("count(./$name)", $element) > 0;
	}

	private static function enable(DOMElement $element, bool $enabled): void {
		InterfaceAssignments::put($element, 'disabled', null);
		if (!$enabled) {
			InterfaceAssignments::put($element, 'enable', null);
		} elseif ((new DOMXPath($element->ownerDocument))->query('./enable', $element)->length === 0) {
			$element->appendChild($element->ownerDocument->createElement('enable'));
		}
	}

	private static function element(DOMDocument $doc, string $role): DOMElement {
		if (!InterfaceBinding::validRole($role)) {
			throw new DomainException('No such interface.');
		}
		$nodes = (new DOMXPath($doc))->query('/freesense/interfaces/' . $role);
		if ($nodes->length !== 1 || !$nodes->item(0) instanceof DOMElement) {
			throw new DomainException('No such interface.');
		}
		return $nodes->item(0);
	}

	/** Copy the validated record of the staged document into the live one, in place, so siblings keep their position. */
	private static function replace(DOMDocument $doc, string $role, DOMElement $staged): void {
		$live = self::element($doc, $role);
		$copy = $doc->importNode($staged, true);
		$live->parentNode->replaceChild($copy, $live);
	}
}
