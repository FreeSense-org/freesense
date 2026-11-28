<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Saved LAN DHCP choices, independent of service state. */
final readonly class LanSettings {
	private function __construct(public bool $enabled = false, public ?string $from = null, public ?string $to = null,
		public ?string $gateway = null, public array $dns = [], public int $defaultLease = 7200, public int $maxLease = 86400,
		public array $reservations = [], public ?string $registrationDomain = null, public string $registrationPolicy = 'default') {}

	public static function fromDocument(DOMDocument $doc): self {
		$sections = (new DOMXPath($doc))->query('/freesense/*[local-name()="dhcpd"]');
		if ($sections->length === 0) {
			return new self();
		}
		if ($sections->length !== 1) {
			throw new InvalidArgumentException('Expected one DHCPv4 server section.');
		}
		$roles = XmlFields::elements($sections->item(0));
		if ($roles === []) {
			return new self();
		}
		if (count($roles) !== 1 || $roles[0]->tagName !== 'lan') {
			throw new InvalidArgumentException('The DHCPv4 server requires one LAN section.');
		}
		$fields = [];
		$dns = $reservations = [];
		foreach (XmlFields::elements($roles[0]) as $node) {
			$name = $node->tagName;
			if ($name === 'staticmap') {
				$row = StaticMapping::fromXml($node);
				if (isset($reservations[$row->id]) || count($reservations) >= StaticMapping::MAX_ROWS) {
					throw new InvalidArgumentException('Too many static mappings or a repeated identifier.');
				}
				$reservations[$row->id] = $row;
				continue;
			}
			if ($name === 'dnsserver') {
				self::addDns($dns, XmlFields::text($node));
				continue;
			}
			if (isset($fields[$name]) || !in_array($name, ['enable', 'range', 'gateway', 'defaultleasetime', 'maxleasetime', 'registrationDomain',
				'registrationPolicy', 'dnsregpolicy'], true)) {
				throw new InvalidArgumentException('Unknown or repeated DHCPv4 setting.');
			}
			if ($name === 'range') {
				$bounds = [];
				foreach (XmlFields::elements($node) as $bound) {
					if (!in_array($bound->tagName, ['from', 'to'], true) || isset($bounds[$bound->tagName])) {
						throw new InvalidArgumentException('Unexpected or repeated DHCP pool endpoint.');
					}
					$bounds[$bound->tagName] = XmlFields::text($bound);
				}
				$fields[$name] = $bounds;
			} else {
				$fields[$name] = XmlFields::text($node);
			}
		}
		if (($fields['enable'] ?? '') !== '') {
			throw new InvalidArgumentException('Expected an empty DHCPv4 enable flag.');
		}
		StaticMappings::checkUnique($reservations);
		return new self(isset($fields['enable']), $fields['range']['from'] ?? null, $fields['range']['to'] ?? null,
			$fields['gateway'] ?? null, $dns, self::seconds($fields['defaultleasetime'] ?? '7200'),
			self::seconds($fields['maxleasetime'] ?? '86400'), $reservations,
			isset($fields['registrationDomain']) ? DhcpRegistration::domain($fields['registrationDomain']) : null,
			DhcpRegistration::policy($fields['registrationPolicy'] ?? 'default'));
	}

	public function requireFreeAddress(string $address): void {
		if (($this->enabled && $this->from !== null && $this->to !== null && ip2long($address) >= ip2long($this->from) && ip2long($address) <= ip2long($this->to))
			|| array_any($this->reservations, static fn(StaticMapping $row): bool => $row->address === $address)) {
			throw new InvalidField('address', 'The LAN DHCP pool or a reservation overlaps an IP Alias.');
		}
	}

	public static function addDns(array &$servers, string $value): void {
		if (!TextFormat::Ipv4Unicast->accepts($value) || count($servers) >= 4 || in_array($value, $servers, true)) {
			throw new InvalidArgumentException('Use up to four distinct unicast IPv4 DNS servers.');
		}
		$servers[] = $value;
	}

	private static function seconds(string $value): int {
		if (!preg_match('/\A[1-9][0-9]{0,9}\z/', $value) || (int)$value > 4294967295) {
			throw new InvalidArgumentException('Lease times must be positive whole seconds within the DHCPv4 lifetime limit.');
		}
		return (int)$value;
	}

	public static function draft(DOMDocument $doc, ?self $saved = null): array {
		$saved ??= self::fromDocument($doc);
		$device = $cidr = null;
		try {
			$binding = InterfaceBinding::forRole($doc, 'lan');
			$device = $binding->device;
			[$address, $prefix] = $binding->configuredStaticIpv4();
			$cidr = "$address/$prefix";
		} catch (InvalidArgumentException) {
			// An unassigned or dynamic LAN still permits reading and disabling a saved service.
		}
		$mode = match ($saved->gateway) { null => 'auto', 'none' => 'none', default => 'explicit' };
		$state = ['device' => $device, 'cidr' => $cidr, 'enabled' => $saved->enabled, 'from' => $saved->from,
			'to' => $saved->to, 'routerMode' => $mode, 'gateway' => $mode === 'explicit' ? $saved->gateway : null,
			'dns' => $saved->dns, 'defaultLease' => $saved->defaultLease, 'maxLease' => $saved->maxLease];
		if ($saved->registrationDomain !== null) { $state['registrationDomain'] = $saved->registrationDomain; }
		if ($saved->registrationPolicy !== 'default') { $state['registrationPolicy'] = $saved->registrationPolicy; }
		$inputs = $saved->reservations ? [$state, array_values($saved->reservations)] : $state;
		return $state + ['revision' => hash('sha256', json_encode($inputs, JSON_THROW_ON_ERROR))];
	}

	/** The caller holds the writer lock. Disabling only removes the enable marker. */
	public static function replace(DOMDocument $doc, array $values): array {
		$draft = self::draft($doc);
		if (!hash_equals($draft['revision'], $values['revision'])) {
			throw new DomainException('The LAN assignment or DHCP settings changed.');
		}
		$path = new DOMXPath($doc);
		if (!$values['enabled']) {
			$path->query('/freesense/dhcpd/lan/enable')->item(0)?->remove();
			return self::draft($doc);
		}
		ServerRelayExclusion::requireNoRelay($doc, 4);
		$section = $path->query('/freesense/dhcpd')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('dhcpd'));
		$lan = $doc->createElement('lan');
		$lan->appendChild($doc->createElement('enable'));
		$range = $lan->appendChild($doc->createElement('range'));
		foreach (['from', 'to'] as $name) {
			$range->appendChild($doc->createElement($name))->textContent = $values[$name];
		}
		if ($values['routerMode'] !== 'auto') {
			$lan->appendChild($doc->createElement('gateway'))->textContent = $values['routerMode'] === 'none' ? 'none' : $values['gateway'];
		}
		foreach ($values['dns'] ?? [] as $server) {
			$lan->appendChild($doc->createElement('dnsserver'))->textContent = $server;
		}
		foreach (['defaultleasetime' => 'defaultLease', 'maxleasetime' => 'maxLease'] as $name => $key) {
			$lan->appendChild($doc->createElement($name))->textContent = (string)$values[$key];
		}
		foreach (['registrationDomain','registrationPolicy'] as $key) {
			if (isset($values[$key]) && $values[$key] !== '' && !($key === 'registrationPolicy' && $values[$key] === 'default')) {
				$value = $key === 'registrationDomain' ? DhcpRegistration::domain($values[$key]) : DhcpRegistration::policy($values[$key]);
				$lan->appendChild($doc->createElement($key))->textContent = $value;
			}
		}
		// The pinned DNS Registration policy of the subnet (Dhcp\LeaseRegistration) is kept as saved.
		foreach ($path->query('/freesense/dhcpd/lan/dnsregpolicy') as $row) { $lan->appendChild($row->cloneNode(true)); }
		foreach ($path->query('/freesense/dhcpd/lan/staticmap') as $row) { $lan->appendChild($row->cloneNode(true)); }
		$section->replaceChildren($lan);
		ServerConfig::fromSaved($doc);
		DhcpRegistration::records($doc, []);
		return self::draft($doc);
	}
}
