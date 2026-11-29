<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\IpLiteral;
use DOMDocument;
use DOMElement;
use FreeSense\Validation\TextFormat;
use DOMXPath;
use InvalidArgumentException;

/* Resolve an enabled firewall interface from one configuration snapshot. */
final readonly class InterfaceBinding {
	private function __construct(public string $device, private DOMElement $element) {}

	/** A kernel device an assignment can use; VLAN and QinQ names carry their tags (`vtnet1.10`, `vtnet1.100.200`). */
	public static function validDevice(string $name): bool {
		return SnapshotCollector::validDevice($name)
			&& $name !== 'inet6'
			// The 1.2 6rd/6to4 tunnel name `<role>_stf` (StfTunnel) is the one interface name without a unit number.
			&& preg_match('/^(?:[a-z][a-z0-9_]*[0-9](?:\.[0-9]{1,4}){0,2}|epair[0-9]+[ab]|(?:wan|lan|opt[1-9][0-9]{0,2})_stf)$/D', $name) === 1
			&& preg_match('/^(?:lo|enc|pflog|pfsync|pflow)[0-9]+$/D', $name) !== 1;
	}

	/** Reserve a new OPT assignment. Virtual devices can be provisioned by their owner later in boot. */
	public static function assignOpt(DOMDocument $doc, string $role, string $device): void {
		if (!self::validInternalRole($role) || $role === 'lan' || !self::validDevice($device)) {
			throw new InvalidArgumentException('Choose an OPT role and a valid interface device.');
		}
		[$assignments, $owners] = self::assignments($doc);
		if (array_key_exists($role, $assignments)) {
			if (self::resolve($assignments[$role], $owners, $role)->device === $device) {
				return;
			}
			throw new InvalidArgumentException('The requested interface role already has an assignment.');
		}
		if (array_key_exists($device, $owners)) {
			throw new InvalidArgumentException('That device already has an assignment.');
		}
		$interfaces = (new DOMXPath($doc))->query('/freesense/interfaces')->item(0)
			?? $doc->documentElement->appendChild($doc->createElement('interfaces'));
		$entry = $interfaces->appendChild($doc->createElement($role));
		$entry->appendChild($doc->createElement('if', $device));
		$entry->appendChild($doc->createElement('enable'));
	}

	/** Reserve disabled/conflicting names too; an additive editor can never reassign them. */
	public static function allocation(DOMDocument $doc): array {
		[$assigned, $owners] = self::assignments($doc);
		$rows = [];
		foreach ($assigned as $role => $element) {
			if (!self::validRole($role)) {
				continue;
			}
			$row = ['role'=>$role, 'device'=>null, 'enabled'=>false];
			if ($element !== null) {
				try {
					$device = self::scalar($element, 'device') ?? self::scalar($element, 'if');
					$row['device'] = is_string($device) && self::validDevice($device) ? $device : null;
					$row['enabled'] = self::scalar($element, 'enable') === '' && self::scalar($element, 'disabled') === null;
				} catch (InvalidArgumentException) {
					// Ambiguous assignments still occupy their names and claimed devices.
				}
			}
			$rows[] = $row;
		}
		$next = 1;
		while (array_key_exists('opt' . $next, $assigned)) {
			++$next;
		}
		return ['assignments'=>$rows, 'nextRole'=>'opt' . $next, 'claimed'=>array_keys($owners)];
	}

	public static function forRole(DOMDocument $doc, string $role): self {
		if (!self::validRole($role)) {
			throw new InvalidArgumentException('Unknown firewall interface role.');
		}
		[$assignments, $owners] = self::assignments($doc);
		return self::resolve($assignments[$role] ?? null, $owners, $role);
	}

	/** Ordered role-to-device choices also identify changes to the bindings underlying a settings revision. */
	public static function internalAssignments(DOMDocument $doc): array {
		return array_map(static fn (self $binding): string => $binding->device, self::selectableInternalBindings($doc));
	}

	/** Read-only role choices include uplinks and routed interfaces. */
	public static function diagnosticAssignments(DOMDocument $doc): array {
		return array_map(static fn(self $binding): string => $binding->device, self::selectableBindings($doc));
	}

	/** Enabled, uniquely owned ordinary firewall interface bindings. */
	public static function selectableBindings(DOMDocument $doc): array {
		[$assignments, $owners] = self::assignments($doc);
		$choices = [];
		foreach ($assignments as $role => $element) {
			if (!self::validRole($role)) {
				continue;
			}
			try {
				$choices[$role] = self::resolve($element, $owners, $role);
			} catch (InvalidArgumentException) {
				// An unassigned, disabled or ambiguously owned interface has no unique device to select.
			}
		}
		return $choices;
	}

	/** @return array<string, self> Enabled, independently owned internal interfaces in configuration order. */
	public static function selectableInternalBindings(DOMDocument $doc, ?array $bindings = null): array {
		$choices = [];
		foreach ($bindings ?? self::selectableBindings($doc) as $role => $binding) {
			if (!self::validInternalRole($role)) {
				continue;
			}
			try {
				$choices[$role] = $binding->asInternal($role);
			} catch (InvalidArgumentException) {
				// Disabled or conflicting assignments cannot be offered for selection.
			}
		}
		return $choices;
	}

	/** Resolve configured primary addresses. Ambiguous addresses cannot identify one selected interface. */
	public static function internalListenerAddresses(DOMDocument $doc): array {
		return self::configuredListenerAddresses($doc, true);
	}

	/** Offer external or routed roles only to callers that explicitly support them. */
	public static function configuredListenerAddresses(DOMDocument $doc, bool $internalOnly): array {
		$addresses = $choices = [];
		$bindings = self::selectableBindings($doc);
		foreach ($bindings as $role=>$binding) {
			foreach (['ipv4'=>'ipaddr','ipv6'=>'ipaddrv6'] as $family=>$field) {
				$value = $binding->field($field) ?? '';
				if (!TextFormat::RoutedHost->accepts($value)) continue;
				$ip = IpLiteral::parse($value);
				if ($ip->version() !== ($family === 'ipv4' ? 4 : 6)) continue;
				$address = $ip->selector();
				$addresses[$address] = ($addresses[$address] ?? 0) + 1;
				$choices[$role][] = ['role'=>$role,'device'=>$binding->device,'label'=>$binding->field('descr') ?: strtoupper($role),
					'family'=>$family,'address'=>$address];
			}
		}
		$available = [];
		foreach (($internalOnly ? self::selectableInternalBindings($doc,$bindings) : $bindings) as $role=>$binding) {
			foreach ($choices[$role] ?? [] as $row) {
				if ($addresses[$row['address']] === 1) $available[] = $row;
			}
		}
		return $available;
	}

	/** Resolve only the requested roles, in order. At activation supply a single live snapshot. */
	public static function internalDevices(DOMDocument $doc, array $roles, ?InterfaceSnapshot $observed = null,
		bool $requireMulticast = false): array {
		if ($requireMulticast && $observed === null) {
			throw new InvalidArgumentException('Expected an ordered interface selection and a snapshot for multicast checks.');
		}
		$devices = [];
		foreach (self::internalBindings($doc, $roles) as $binding) {
			if ($observed !== null) {
				self::requireLinkFlags($observed->devices, $binding->device, $requireMulticast);
			}
			$devices[] = $binding->device;
		}
		return $devices;
	}

	/** @return array<string, self> Validated internal bindings keyed by the requested logical role. */
	public static function internalBindings(DOMDocument $doc, array $roles): array {
		if (!array_is_list($roles)) {
			throw new InvalidArgumentException('Expected an ordered interface selection.');
		}
		[$assignments, $owners] = self::assignments($doc);
		$bindings = [];
		foreach ($roles as $role) {
			if (!is_string($role) || !self::validInternalRole($role) || isset($bindings[$role])) {
				throw new InvalidArgumentException('Choose each internal LAN or OPT assignment once.');
			}
			$bindings[$role] = self::resolve($assignments[$role] ?? null, $owners, $role)->asInternal($role);
		}
		return $bindings;
	}

	public static function requireLinkFlags(array $devices, string $device, bool $multicast = false): void {
		$flags = $devices[$device]['flags'] ?? [];
		if (!in_array('UP', $flags, true) || in_array('LOOPBACK', $flags, true)
			|| ($multicast && !in_array('MULTICAST', $flags, true))) {
			throw new InvalidArgumentException("The selected $device interface lacks the required live link flags.");
		}
	}

	public static function validInternalRole(string $role): bool {
		return $role === 'lan' || preg_match('/\Aopt[1-9][0-9]{0,28}\z/', $role) === 1;
	}

	public static function validRole(string $role): bool {
		return $role === 'wan' || self::validInternalRole($role);
	}

	private function asInternal(string $role): self {
		foreach (['upstream4', 'upstream6', 'gateway', 'gatewayv6'] as $field) {
			if (trim($this->field($field) ?? '') !== '') {
				throw new InvalidArgumentException("The selected $role interface has an upstream gateway.");
			}
		}
		// These address modes may obtain an uplink dynamically before the relay starts.
		if (in_array($this->field('ipaddr'), ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'], true)
			|| in_array($this->field('ipaddrv6'), ['slaac', 'dhcp6', '6to4', '6rd'], true)
			|| preg_match('/\A(?:ovpn|ipsec|gif|gre)/', $this->device)
			|| preg_match('/\A(?:ovpn|ipsec|gif|gre)/', $this->field('if'))) {
			throw new InvalidArgumentException("The selected $role interface is a dynamic uplink or routed tunnel.");
		}
		return $this;
	}

	/** Index even disabled and external assignments so competing port and device ownership is visible. */
	private static function assignments(DOMDocument $doc): array {
		$containers = (new DOMXPath($doc))->query('/freesense/interfaces');
		if ($containers->length > 1) {
			throw new InvalidArgumentException('Ambiguous interface assignments.');
		}
		$assignments = $owners = [];
		foreach ($containers->item(0)?->childNodes ?? [] as $element) {
			if (!$element instanceof DOMElement) {
				continue;
			}
			$role = $element->tagName;
			if ($element->namespaceURI === null) {
				$assignments[$role] = array_key_exists($role, $assignments) ? null : $element;
			}
			foreach ($element->childNodes as $field) {
				if ($field instanceof DOMElement && $field->namespaceURI === null && in_array($field->tagName, ['if', 'device'], true)) {
					$name = trim($field->textContent);
					$owners[$name] = ($owners[$name] ?? $element) === $element ? $element : false;
				}
			}
		}
		return [$assignments, $owners];
	}

	private static function resolve(?DOMElement $element, array $owners, string $role): self {
		if ($element === null) {
			throw new InvalidArgumentException("Expected exactly one configured $role interface.");
		}
		if (self::scalar($element, 'enable') !== '' || self::scalar($element, 'disabled') !== null) {
			throw new InvalidArgumentException("An enabled $role assignment is required.");
		}
		$port = self::scalar($element, 'if');
		$device = self::scalar($element, 'device') ?? $port;
		if ($port === null || !self::validDevice($port) || !self::validDevice($device)) {
			throw new InvalidArgumentException("The configured $role device is unavailable for firewall policy.");
		}
		if (($owners[$port] ?? null) !== $element || ($owners[$device] ?? null) !== $element) {
			throw new InvalidArgumentException("The $role device is shared by another assignment.");
		}
		return new self($device, $element);
	}

	/** Exact configured port and device values, including disabled competing assignments. */
	public static function otherDevices(DOMXPath $path, string $role): array {
		$names = [];
		foreach ($path->query('/freesense/interfaces/*/*[self::if or self::device]') as $other) {
			if ($other->parentNode->nodeName !== $role) {
				$names[] = $other->textContent;
			}
		}
		return $names;
	}

	public function field(string $name): ?string {
		return self::scalar($this->element, $name);
	}

	/** Return the saved address and prefix only if the operating system confirms the binding. */
	public function activeStaticIpv4(InterfaceSnapshot $interfaces): array {
		[$address, $prefix] = $this->configuredStaticIpv4();
		self::requireStaticIpv4($interfaces->devices, $this->device, $address, (int)$prefix);
		return [$address, $prefix];
	}

	/** Confirm an assigned address, including its prefix, in one observed interface snapshot. */
	public static function requireStaticIpv4(array $devices, string $name, string $address, int $prefix): void {
		$device = $devices[$name] ?? [];
		if (!in_array('UP', $device['flags'] ?? [], true)
			|| in_array('LOOPBACK', $device['flags'], true)
			|| !in_array(['address' => $address, 'prefix' => $prefix], $device['inet'] ?? [], true)) {
			throw new InvalidArgumentException('An assigned, active static IPv4 address and prefix are required.');
		}
	}

	public function configuredStaticIpv4(): array {
		return LanAddress::parse($this->field('ipaddr') . '/' . $this->field('subnet'));
	}

	public function configuredIpv4Network(): string {
		return LanAddress::network(implode('/', $this->configuredStaticIpv4()));
	}

	private static function scalar(DOMElement $element, string $name): ?string {
		$value = null;
		foreach ($element->childNodes as $node) {
			if (!$node instanceof DOMElement || $node->tagName !== $name) {
				continue;
			}
			if ($value !== null || $node->childElementCount !== 0 || $node->namespaceURI !== null) {
				throw new InvalidArgumentException('The interface assignment contains an ambiguous field.');
			}
			$value = $node->textContent;
		}
		return $value;
	}

	public static function linkLocalSource(array $devices, string $device): string {
		self::requireLinkFlags($devices, $device, true);
		$sources = [];
		foreach ($devices[$device]['inet6'] ?? [] as $address) {
			if (($address['scope'] ?? null) === 'link' && ($address['flags'] ?? null) === [] && ($address['prefix'] ?? null) === 64) {
				$host = IpLiteral::parse($address['address'] ?? '');
				if ($host?->isIpv6Gateway() && !$host->isRoutedIpv6()) {
					$sources[] = $host->selector();
				}
			}
		}
		if (count($sources) !== 1) {
			throw new \DomainException('The interface needs exactly one usable link-local IPv6 source.');
		}
		return $sources[0];
	}
}
