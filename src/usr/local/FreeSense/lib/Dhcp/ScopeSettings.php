<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Saved DHCPv4 choices of one interface (`dhcpd/<role>`, the pinned element names), independent of service state. */
final readonly class ScopeSettings {
	public const int MAX_POOLS = 16;

	private function __construct(public string $role, public bool $enabled = false, public ?string $from = null, public ?string $to = null,
		public ?string $gateway = null, public array $dns = [], public int $defaultLease = 7200, public int $maxLease = 86400,
		public array $reservations = [], public ?string $registrationDomain = null, public string $registrationPolicy = 'default',
		public array $options = [], public array $pools = [], public string $dnsRegistrationPolicy = 'default') {}

	/** @return array<string,self> role => saved choices, in configuration order. The WAN has no DHCP server. */
	public static function all(DOMDocument $doc): array {
		$sections = (new DOMXPath($doc))->query('/freesense/*[local-name()="dhcpd"]');
		if ($sections->length === 0) {
			return [];
		}
		if ($sections->length !== 1) {
			throw new InvalidArgumentException('Expected one DHCPv4 server section.');
		}
		$result = [];
		foreach (XmlFields::elements($sections->item(0)) as $element) {
			$role = $element->tagName;
			if (!InterfaceBinding::validInternalRole($role) || isset($result[$role])) {
				throw new InvalidArgumentException('The DHCPv4 server serves each LAN or OPT interface at most once.');
			}
			$result[$role] = self::read($element);
		}
		return $result;
	}

	public static function fromDocument(DOMDocument $doc, string $role): self {
		if (!InterfaceBinding::validInternalRole($role)) {
			throw new InvalidArgumentException('The DHCP server is not offered on this interface.');
		}
		return self::all($doc)[$role] ?? new self($role);
	}

	private static function read(DOMElement $element): self {
		$fields = [];
		$dns = $reservations = $pools = [];
		foreach (XmlFields::elements($element) as $node) {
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
			if ($name === 'pool') {
				if (count($pools) >= self::MAX_POOLS) {
					throw new InvalidArgumentException('Too many additional DHCP pools.');
				}
				$pools[] = self::readPool($node);
				continue;
			}
			// The shared client options; their values are checked by their owner.
			if (ScopeOptions::element($name, ScopeOptions::SCOPE) !== null) {
				continue;
			}
			if (isset($fields[$name]) || !in_array($name, ['enable', 'range', 'gateway', 'defaultleasetime', 'maxleasetime', 'registrationDomain',
				'registrationPolicy', 'dnsregpolicy'], true)) {
				throw new InvalidArgumentException('Unknown or repeated DHCPv4 setting.');
			}
			if ($name === 'range') {
				$fields[$name] = self::bounds($node);
			} else {
				$fields[$name] = XmlFields::text($node);
			}
		}
		if (($fields['enable'] ?? '') !== '') {
			throw new InvalidArgumentException('Expected an empty DHCPv4 enable flag.');
		}
		StaticMappings::checkUnique($reservations);
		return new self($element->tagName, isset($fields['enable']), $fields['range']['from'] ?? null, $fields['range']['to'] ?? null,
			$fields['gateway'] ?? null, $dns, self::seconds($fields['defaultleasetime'] ?? '7200'),
			self::seconds($fields['maxleasetime'] ?? '86400'), $reservations,
			isset($fields['registrationDomain']) ? DhcpRegistration::domain($fields['registrationDomain']) : null,
			DhcpRegistration::policy($fields['registrationPolicy'] ?? 'default'), ScopeOptions::read($element, ScopeOptions::SCOPE), $pools,
			DhcpRegistration::policy(($fields['dnsregpolicy'] ?? '') === '' ? 'default' : $fields['dnsregpolicy']));
	}

	private static function bounds(DOMElement $node): array {
		$bounds = [];
		foreach (XmlFields::elements($node) as $bound) {
			if (!in_array($bound->tagName, ['from', 'to'], true) || isset($bounds[$bound->tagName])) {
				throw new InvalidArgumentException('Unexpected or repeated DHCP pool endpoint.');
			}
			$bounds[$bound->tagName] = XmlFields::text($bound);
		}
		return $bounds;
	}

	/** One pinned additional pool (`dhcpd/<role>/pool`). */
	private static function readPool(DOMElement $node): array {
		$range = null;
		$description = '';
		foreach (XmlFields::elements($node) as $child) {
			if ($child->tagName === 'range' && $range === null) {
				$range = self::bounds($child);
			} elseif ($child->tagName === 'descr') {
				$description = XmlFields::text($child);
			} elseif (ScopeOptions::element($child->tagName, ScopeOptions::POOL) === null) {
				throw new InvalidArgumentException('Unknown or repeated additional DHCP pool setting.');
			}
		}
		return ['from' => $range['from'] ?? '', 'to' => $range['to'] ?? '', 'description' => $description]
			+ ScopeOptions::read($node, ScopeOptions::POOL);
	}

	/** The address ranges of every pool, the primary one first, whether or not they are usable now. */
	public function ranges(): array {
		$ranges = $this->from === null || $this->to === null ? [] : [[$this->from, $this->to]];
		foreach ($this->pools as $pool) {
			$ranges[] = [$pool['from'], $pool['to']];
		}
		return $ranges;
	}

	public function requireFreeAddress(string $address): void {
		if (($this->enabled && array_any($this->ranges(), static fn(array $range): bool => ip2long($address) >= ip2long($range[0]) && ip2long($address) <= ip2long($range[1])))
			|| array_any($this->reservations, static fn(StaticMapping $row): bool => $row->address === $address)) {
			throw new InvalidField('address', 'A DHCP pool or reservation overlaps an IP Alias.');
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

	public static function draft(DOMDocument $doc, string $role, ?self $saved = null): array {
		$saved ??= self::fromDocument($doc, $role);
		$device = $cidr = null;
		try {
			$binding = InterfaceBinding::forRole($doc, $role);
			$device = $binding->device;
			[$address, $prefix] = $binding->configuredStaticIpv4();
			$cidr = "$address/$prefix";
		} catch (InvalidArgumentException) {
			// An unassigned or dynamic interface still permits reading and disabling a saved server.
		}
		$mode = match ($saved->gateway) { null => 'auto', 'none' => 'none', default => 'explicit' };
		$state = ['interface' => $role, 'device' => $device, 'cidr' => $cidr, 'enabled' => $saved->enabled, 'from' => $saved->from,
			'to' => $saved->to, 'routerMode' => $mode, 'gateway' => $mode === 'explicit' ? $saved->gateway : null,
			'dns' => $saved->dns, 'defaultLease' => $saved->defaultLease, 'maxLease' => $saved->maxLease];
		if ($saved->registrationDomain !== null) { $state['registrationDomain'] = $saved->registrationDomain; }
		if ($saved->registrationPolicy !== 'default') { $state['registrationPolicy'] = $saved->registrationPolicy; }
		$extra = $saved->options;
		if ($saved->dnsRegistrationPolicy !== 'default') { $extra['dnsRegistrationPolicy'] = $saved->dnsRegistrationPolicy; }
		if ($saved->pools) { $extra['pools'] = $saved->pools; }
		$inputs = $extra ? [$state, array_values($saved->reservations), $extra] : ($saved->reservations ? [$state, array_values($saved->reservations)] : $state);
		$pools = [];
		foreach ($saved->pools as $index => $pool) {
			$pools[] = ['id' => $index] + $pool + self::defaults(ScopeOptions::POOL);
		}
		return $state + $saved->options + self::defaults(ScopeOptions::SCOPE) + ['dnsRegistrationPolicy' => $saved->dnsRegistrationPolicy,
			'pools' => $pools, 'revision' => hash('sha256', json_encode($inputs, JSON_THROW_ON_ERROR))];
	}

	/** The value an editor shows for an option that is not set. */
	public static function defaults(array $names): array {
		$values = [];
		foreach ($names as $name) {
			$values[$name] = match (ScopeOptions::FIELDS[$name][1]) {
				'flag' => false, 'servers' => [], 'deny' => 'disabled', default => '',
			};
		}
		return $values;
	}

	/** The `dhcpd/<role>` element, created with its section when missing. */
	public static function element(DOMDocument $doc, string $role): DOMElement {
		$path = new DOMXPath($doc);
		$section = $path->query('/freesense/dhcpd')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('dhcpd'));
		return $path->query($role, $section)->item(0) ?? $section->appendChild($doc->createElement($role));
	}

	/**
	 * The caller holds the writer lock. A client option that the request omits keeps its saved value. Disabling removes the enable
	 * marker and keeps the pool; static ARP stays in force without the server, as in 1.2.
	 */
	public static function replace(DOMDocument $doc, string $role, array $values, bool $mayCustom = false): array {
		$draft = self::draft($doc, $role);
		if (!hash_equals($draft['revision'], $values['revision'])) {
			throw new DomainException('The interface assignment or DHCP settings changed.');
		}
		$saved = self::fromDocument($doc, $role);
		$options = ScopeOptions::validate($values, ScopeOptions::SCOPE);
		self::requireCustomGrant($saved->options, $options, $mayCustom);
		$changed = array_filter($options, static fn(mixed $value, string $name): bool => $value !== $draft[$name], ARRAY_FILTER_USE_BOTH);
		if (isset($values['dnsRegistrationPolicy']) && $values['dnsRegistrationPolicy'] !== $draft['dnsRegistrationPolicy']) {
			$changed['dnsRegistrationPolicy'] = DhcpRegistration::policy($values['dnsRegistrationPolicy']);
		}
		if (!$values['enabled']) {
			(new DOMXPath($doc))->query("/freesense/dhcpd/$role/enable")->item(0)?->remove();
			if ($changed !== []) {
				self::writeOptions(self::element($doc, $role), $changed);
				self::check($doc, $role);
			}
			return self::draft($doc, $role);
		}
		ServerRelayExclusion::requireNoRelay($doc, 4);
		if (!isset(ServerInterfaces::offered($doc)[$role])) {
			throw new InvalidField('enabled', 'The DHCP server needs an enabled internal interface with a static IPv4 subnet.');
		}
		$record = self::element($doc, $role);
		$edit = new XmlEdit($record);
		$edit->flag('enable', true);
		$edit->nested('range', ['from' => $values['from'], 'to' => $values['to']]);
		$edit->text('gateway', $values['routerMode'] === 'auto' ? null : ($values['routerMode'] === 'none' ? 'none' : $values['gateway']));
		$edit->repeated('dnsserver', $values['dns'] ?? []);
		$edit->text('defaultleasetime', (string)$values['defaultLease']);
		$edit->text('maxleasetime', (string)$values['maxLease']);
		foreach (['registrationDomain', 'registrationPolicy'] as $key) {
			$value = $values[$key] ?? '';
			if ($value !== '' && !($key === 'registrationPolicy' && $value === 'default')) {
				$value = $key === 'registrationDomain' ? DhcpRegistration::domain($value) : DhcpRegistration::policy($value);
			} else {
				$value = null;
			}
			$edit->text($key, $value);
		}
		// The pool list, the static mappings and everything not submitted stay as saved.
		self::writeOptions($record, $changed);
		self::check($doc, $role);
		return self::draft($doc, $role);
	}

	private static function writeOptions(DOMElement $record, array $changed): void {
		$edit = new XmlEdit($record);
		if (isset($changed['dnsRegistrationPolicy'])) {
			$edit->text('dnsregpolicy', $changed['dnsRegistrationPolicy'] === 'default' ? null : $changed['dnsRegistrationPolicy']);
			unset($changed['dnsRegistrationPolicy']);
		}
		ScopeOptions::write($edit, $changed);
	}

	private static function requireCustomGrant(array $saved, array $options, bool $mayCustom): void {
		if (!$mayCustom && ScopeOptions::changesCustom($saved, $options)) {
			throw new InvalidField('customKeaConfig', 'Changing the custom Kea configuration requires the DHCP custom configuration privilege.');
		}
	}

	private static function check(DOMDocument $doc, string $role): void {
		$saved = self::fromDocument($doc, $role);
		if (isset($saved->options['staticArp']) && array_any($saved->reservations, static fn(StaticMapping $row): bool => $row->address === null && $row->mac !== null)) {
			throw new InvalidField('staticArp', 'Static ARP is enabled: every static mapping with a MAC address needs an IP address.');
		}
		ServerConfig::fromSaved($doc);
		DhcpRegistration::records($doc, []);
	}

	/** Add (`$id` null), change or remove (`$values` null) one additional address pool. The caller holds the writer lock. */
	public static function changePool(DOMDocument $doc, string $role, string $revision, ?int $id, ?array $values, bool $mayCustom = false): array {
		$draft = self::draft($doc, $role);
		if (!hash_equals($draft['revision'], $revision)) {
			throw new DomainException('The DHCP settings of this interface changed. Refresh the pool.');
		}
		$saved = self::fromDocument($doc, $role);
		if ($id !== null && !isset($saved->pools[$id])) {
			throw new InvalidField('id', 'The selected address pool no longer exists.');
		}
		$record = self::element($doc, $role);
		$node = $id === null ? null : (new XmlEdit($record))->children('pool')[$id];
		if ($values === null) {
			$node?->remove();
		} else {
			if ($id === null && count($saved->pools) >= self::MAX_POOLS) {
				throw new InvalidField('from', 'The additional pool limit of this interface has been reached.');
			}
			$facts = ServerInterfaces::offered($doc)[$role]
				?? throw new InvalidField('from', 'The DHCP server needs an enabled internal interface with a static IPv4 subnet.');
			$options = ScopeOptions::validate($values, ScopeOptions::POOL);
			self::requireCustomGrant($id === null ? [] : $saved->pools[$id], $options, $mayCustom);
			$description = $values['description'] ?? ($id === null ? '' : $saved->pools[$id]['description']);
			if (strlen($description) > 255 || preg_match('/[\x00-\x1f\x7f]/', $description) === 1) {
				throw new InvalidField('description', 'Enter a single line description.');
			}
			// Checked here too, so a disabled interface does not collect overlapping pools.
			$new = AddressPool::between($values['from'], $values['to'], $facts['address'], $facts['prefix']);
			$others = $saved->from === null || $saved->to === null ? [] : [[$saved->from, $saved->to]];
			foreach ($saved->pools as $index => $pool) {
				if ($index !== $id) {
					$others[] = [$pool['from'], $pool['to']];
				}
			}
			foreach ($others as [$from, $to]) {
				if ($new->overlaps($from, $to)) {
					throw new InvalidField('from', 'The range must not overlap the range of another pool of this interface.');
				}
			}
			$node ??= $record->appendChild($doc->createElement('pool'));
			$pool = new XmlEdit($node);
			$pool->nested('range', ['from' => $values['from'], 'to' => $values['to']]);
			$pool->text('descr', $description === '' ? null : $description);
			ScopeOptions::write($pool, $options);
		}
		self::check($doc, $role);
		return self::draft($doc, $role);
	}
}
