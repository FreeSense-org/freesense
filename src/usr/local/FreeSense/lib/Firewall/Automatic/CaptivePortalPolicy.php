<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\Service\ZoneNetwork;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * Captive portal enforcement, as 1.2 builds it: on each zone interface the Ethernet rules tag unknown traffic for the
 * redirect to the portal and call the zone's anchors, and one quick block, before every configured rule, stops whatever the
 * anchors have not tagged as signed in. Only the anchors change at run time and they can only add that tag, so a missing
 * or failed anchor, daemon or database leaves clients blocked. An interface without a static address is blocked whole.
 * Absent when no zone is enabled. Pure: the input is the journaled form.
 *
 * A `closed` zone stands in for one whose enforcement could not be loaded: no Ethernet rules, tables or redirects, only a
 * block of everything from its interfaces to anywhere but the firewall itself, until a later activation succeeds.
 */
final readonly class CaptivePortalPolicy {
	public const int MAX_ZONES = 32;
	public const int MAX_INTERFACES = 64;
	/** The anchors pf may hold for the portal, and the Ethernet rule labels it writes. */
	public const string ANCHOR = '/\Acpzoneid_[1-9][0-9]{0,4}_(?:auth|passthrumac|allowedhosts)(?:\/[a-z0-9_.]{1,64})?\z/D';
	public const string LABEL = '/\Afs:cp-[1-9][0-9]{0,4}:(?:rdr|out)\z/D';

	/** @param array{zones:list<array{id:int,https:bool,forward:bool,interfaces:list<array{device:string,address:?string,virtual:list<string>}>,closed?:true}>} $input */
	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$zones = [];
		foreach (PortalConfig::zones($doc) as $name => $zone) {
			if (!PortalConfig::has($zone, 'enable')) continue;
			$id = (int)PortalConfig::text($zone, 'zoneid');
			if ($id < 1 || $id > 57000) throw new InvalidArgumentException("The captive portal zone $name has no usable zone number. Save its configuration.");
			$interfaces = array_map(static fn(array $row): array => ['device' => $row['device'], 'address' => $row['address'], 'virtual' => $row['virtual']],
				ZoneNetwork::interfaces($doc, $name));
			if ($interfaces === []) continue;
			$https = PortalConfig::has($zone, 'httpslogin');
			$zones[] = ['id' => $id, 'https' => $https, 'forward' => $https && !PortalConfig::has($zone, 'nohttpsforwards'), 'interfaces' => $interfaces];
		}
		return $zones === [] ? null : self::fromInput(['zones' => $zones]);
	}

	/**
	 * The confirmed zones with this saved zone closed.
	 * @return ?self null when the zone has no interface device that could be blocked
	 */
	public static function withClosedZone(DOMDocument $doc, string $name, ?self $confirmed): ?self {
		$zone = PortalConfig::zones($doc)[$name] ?? null;
		if ($zone === null) return null;
		$bindings = InterfaceBinding::selectableBindings($doc);
		$interfaces = [];
		foreach (\FreeSense\CaptivePortal\ZoneSettings::list($zone, 'interface') as $role) {
			if (isset($bindings[$role])) $interfaces[] = ['device' => $bindings[$role]->device, 'address' => null, 'virtual' => []];
		}
		if ($interfaces === []) return null;
		$id = (int)PortalConfig::text($zone, 'zoneid');
		$zones = array_values(array_filter($confirmed?->input['zones'] ?? [], static fn(array $other): bool => $other['id'] !== $id));
		if ($id < 1 || $id > 57000) {
			for ($id = 57000; in_array($id, array_column($zones, 'id'), true); $id--);
		}
		$zones[] = ['id' => $id, 'https' => false, 'forward' => false, 'interfaces' => $interfaces, 'closed' => true];
		return self::fromInput(['zones' => $zones]);
	}

	public static function fromInput(mixed $input): self {
		$ipv4 = static fn(mixed $value): bool => is_string($value) && filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
		$zones = is_array($input) && array_keys($input) === ['zones'] ? $input['zones'] : null;
		if (!is_array($zones) || !array_is_list($zones) || $zones === [] || count($zones) > self::MAX_ZONES) {
			throw new InvalidArgumentException('Invalid saved captive portal policy.');
		}
		$ids = [];
		foreach ($zones as $zone) {
			if (!is_array($zone) || (array_keys($zone) !== ['id', 'https', 'forward', 'interfaces']
				&& (array_keys($zone) !== ['id', 'https', 'forward', 'interfaces', 'closed'] || $zone['closed'] !== true)) || !is_int($zone['id']) || $zone['id'] < 1
				|| $zone['id'] > 57000 || isset($ids[$zone['id']]) || !is_bool($zone['https']) || !is_bool($zone['forward'])
				|| ($zone['forward'] && !$zone['https']) || !is_array($zone['interfaces']) || !array_is_list($zone['interfaces'])
				|| $zone['interfaces'] === [] || count($zone['interfaces']) > self::MAX_INTERFACES) {
				throw new InvalidArgumentException('Invalid saved captive portal zone.');
			}
			$ids[$zone['id']] = true;
			foreach ($zone['interfaces'] as $row) {
				if (!is_array($row) || array_keys($row) !== ['device', 'address', 'virtual'] || !is_string($row['device'])
					|| !InterfaceBinding::validDevice($row['device']) || ($row['address'] !== null && !$ipv4($row['address']))
					|| !is_array($row['virtual']) || !array_is_list($row['virtual']) || count($row['virtual']) > 256 || !array_all($row['virtual'], $ipv4)) {
					throw new InvalidArgumentException('Invalid saved captive portal interface.');
				}
			}
		}
		return new self($input);
	}

	public function requireAssignments(DOMDocument $doc): void {
		$changed = new \DomainException('The captive portal zones or their interfaces changed. Review the firewall policy again.');
		if (!array_any($this->input['zones'], static fn(array $zone): bool => isset($zone['closed']))) {
			if (self::fromDocument($doc)?->input !== $this->input) throw $changed;
			return;
		}
		// A closed zone is the stand-in for a saved zone that could not be enforced: its devices must still exist, the
		// enforced zones must still be the saved ones.
		$devices = array_map(static fn($binding): string => $binding->device, InterfaceBinding::selectableBindings($doc));
		$saved = null;
		foreach ($this->input['zones'] as $zone) {
			if (isset($zone['closed'])) {
				if (array_diff(array_column($zone['interfaces'], 'device'), $devices) !== []) throw $changed;
				continue;
			}
			$saved ??= array_column(self::fromDocument($doc)?->input['zones'] ?? [], null, 'id');
			if (($saved[$zone['id']] ?? null) !== $zone) throw $changed;
		}
	}

	/** @return array<string,list<string>> the engine-owned table of each zone's own addresses */
	public function tables(): array {
		$tables = [];
		foreach ($this->input['zones'] as $zone) {
			$addresses = [];
			foreach ($zone['interfaces'] as $row) {
				if ($row['address'] !== null) $addresses = [...$addresses, $row['address'], ...$row['virtual']];
			}
			if ($addresses === []) continue;
			$addresses = array_values(array_unique($addresses));
			sort($addresses, SORT_STRING);
			$tables[self::table($zone['id'])] = $addresses;
		}
		return $tables;
	}

	public static function table(int $id): string {
		return AliasTables::nativeName("cpzoneid_{$id}_cpips");
	}

	/** @return list<array{string,string,string,?string}> action or anchor name, direction, device and label of every Ethernet rule */
	private function etherRules(): array {
		$rules = [];
		foreach ($this->input['zones'] as $zone) {
			if (isset($zone['closed'])) continue;
			['id' => $id, 'interfaces' => $interfaces] = $zone;
			$devices = array_column($interfaces, 'device');
			foreach ($devices as $device) $rules[] = ['pass', 'in', $device, "fs:cp-$id:rdr"];
			foreach ($devices as $device) $rules[] = ['pass', 'out', $device, "fs:cp-$id:out"];
			foreach (['auth', 'passthrumac', 'allowedhosts'] as $kind) {
				foreach ($devices as $device) $rules[] = ["cpzoneid_{$id}_$kind", 'any', $device, null];
			}
		}
		return $rules;
	}

	public function ether(): string {
		$text = '';
		foreach ($this->etherRules() as [$action, $direction, $device, $label]) {
			if ($action !== 'pass') {
				$text .= "ether anchor \"$action/*\" on $device\n";
				continue;
			}
			$id = (int)substr($label, 6);
			$tag = $direction === 'in' ? " tag \"cpzoneid_{$id}_rdr\"" : '';
			$text .= "ether pass $direction on $device label \"$label\"$tag\n";
		}
		return $text;
	}

	/** The Ethernet rules as the kernel reports them, in the form compared by the fingerprint. @return list<array> */
	public function etherRows(): array {
		return array_map(static fn(array $rule): array => ['action' => $rule[0] === 'pass' ? 'pass' : 'anchor', 'direction' => $rule[1], 'quick' => false,
			'interface' => $rule[2], 'interface_not' => false, 'protocol' => 0, 'labels' => $rule[3] === null ? [] : [$rule[3]],
			'anchor' => $rule[0] === 'pass' ? '' : $rule[0]], $this->etherRules());
	}

	public function translation(): string {
		$text = '';
		foreach ($this->input['zones'] as $zone) {
			$table = self::table($zone['id']);
			$ports = ZoneNetwork::ports($zone['id']);
			foreach ($zone['interfaces'] as ['device' => $device, 'address' => $address]) {
				if ($address === null) continue;
				$tag = "cpzoneid_{$zone['id']}_rdr";
				if ($zone['forward']) $text .= "rdr on $device inet proto tcp from any to ! <$table> port 443 tagged $tag -> $address port {$ports['https']}\n";
				$text .= "rdr on $device inet proto tcp from any to ! <$table> port 80 tagged $tag -> $address port {$ports['http']}\n";
			}
		}
		return $text;
	}

	public function filter(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		$pass = $logging->passModifier();
		$block = $logging->block ? ' log' : '';
		$text = '';
		foreach ($this->input['zones'] as $zone) {
			$id = $zone['id'];
			$table = self::table($id);
			$listeners = ZoneNetwork::ports($id);
			if (!$zone['https']) unset($listeners['https']);
			foreach ($zone['interfaces'] as ['device' => $device, 'address' => $address]) {
				if (isset($zone['closed'])) {
					$text .= "block drop in$block quick on $device from any to ! (self) label \"fs:cp-$id:closed\"\n";
					continue;
				}
				if ($address === null) {
					$text .= "block drop in$block quick on $device all label \"fs:cp-$id:noaddress\"\n";
					continue;
				}
				foreach ($listeners as $port) {
					$text .= "pass in$pass quick on $device inet proto tcp from any to <$table> port $port keep state (sloppy) label \"fs:cp-$id:portal\"\n";
					// Without this the sign-in page does not return after a manual disconnect (1.2).
					$text .= "pass out$pass quick on $device inet proto tcp from $address port $port to any flags any keep state (sloppy) label \"fs:cp-$id:portal\"\n";
				}
				// Unknown clients must still get an address.
				$text .= "pass in$pass quick on $device inet proto udp from any port 68 to { 255.255.255.255 $address } port 67 keep state label \"fs:cp-$id:dhcp\"\n";
				$text .= "block drop in$block quick on $device from any to ! <$table> ! tagged cpzoneid_{$id}_auth label \"fs:cp-$id:block\"\n";
			}
		}
		return $text;
	}
}
