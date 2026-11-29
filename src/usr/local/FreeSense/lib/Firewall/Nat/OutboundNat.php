<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Aliases\HostnameAliases;
use FreeSense\Firewall\Automatic\OpenVpnPolicy;
use FreeSense\Firewall\Automatic\PppServerPolicy;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Gateways\Uplinks;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * An approved IPv4 translation program. An empty historical input is the original single automatic rule from the LAN to
 * the WAN. As in 1.2, automatic and hybrid mode also translate every other internal network, and every uplink beside the
 * WAN (`extra`: [device, network] pairs); mappings can name the interface they apply to or select (`interfaces`: role => device), and a
 * WAN without IPv4 has no base rule (`base` false). Automatic rules are IPv4 only, as in 1.2.
 */
final readonly class OutboundNat {
	public const array MODES = ['disabled', 'automatic', 'hybrid', 'manual'];
	public const string LOOPBACK_NETWORK = '127.0.0.0/8';
	public AliasTables $tables;
	private string $text;

	public function __construct(public string $device, public string $network, public string $mode = 'automatic',
		private array $mappings = [], array $addresses = [], array $ports = [], private array $extra = [],
		private array $interfaces = [], public bool $base = true) {
		if (!InterfaceBinding::validDevice($device) || !TextFormat::Ipv4Network->accepts($network)
			|| !in_array($mode, ['automatic', 'hybrid', 'manual'], true) || (($mode === 'automatic') !== ($mappings === []))
			|| !self::validExtra($extra) || !self::validInterfaces($interfaces)) {
			throw new InvalidArgumentException('Invalid approved WAN translation settings.');
		}
		$rows = OutboundMappings::normalize($mappings);
		if ($rows !== $mappings || in_array(false, array_column($rows, 'enabled'), true)) {
			throw new InvalidArgumentException('Noncanonical or disabled outbound mapping in the confirmed generation.');
		}
		$this->tables = new AliasTables($addresses, array_merge([], ...array_map(OutboundMapping::aliasRecords(...), $rows)), $ports);
		foreach ($addresses as $name => $members) {
			if (!array_any($members, static fn(string $member): bool => IpLiteral::parse($member) !== null)) {
				throw new InvalidArgumentException("The confirmed outbound mapping has no address in $name.");
			}
		}
		$text = '';
		OutboundMappings::requireClauseLimit($rows, $this->tables->portSets);
		$roles = static fn(string $role): string => $role === 'wan' ? $device
			: ($interfaces[$role] ?? throw new InvalidArgumentException('A mapping names an interface that is not bound.'));
		foreach ($rows as $fields) {
			self::requireMembers($fields, $addresses);
			foreach (OutboundMapping::fromFields($fields)->lines($roles($fields['interface'] ?? 'wan'), $this->tables, $roles) as $line) {
				$text .= $line;
			}
		}
		if ($mode !== 'manual') {
			if ($base) {
				$text .= "nat on $device inet from $network to any -> ($device) port 1024:65535\n";
			}
			foreach ($extra as [$uplink, $source]) {
				$text .= "nat on $uplink inet from $source to any -> ($uplink) port 1024:65535\n";
			}
		}
		$this->text = $text;
	}

	/** A confirmed alias must still hold an address of every family its mapping translates. */
	private static function requireMembers(array $fields, array $addresses): void {
		foreach (['source', 'destination', 'target'] as $side) {
			$name = str_starts_with($fields[$side] ?? '', '@') ? substr($fields[$side], 1) : null;
			if ($name === null) {
				continue;
			}
			foreach (OutboundMapping::fromFields($fields)->families() as $family) {
				$version = $family === 'inet6' ? 6 : 4;
				if (!array_any($addresses[$name] ?? [], static fn(string $member): bool => IpLiteral::parse($member)?->version() === $version
					|| $member === \FreeSense\Firewall\Aliases\UrlTables::EXTERNAL)) {
					throw new InvalidArgumentException("The confirmed IPv$version outbound mapping has no IPv$version member in $name.");
				}
			}
		}
	}

	private static function validExtra(array $extra): bool {
		return array_is_list($extra) && count($extra) <= 256 && !array_any($extra, static fn(mixed $pair): bool => !is_array($pair) || array_keys($pair) !== [0, 1]
			|| !is_string($pair[0]) || !InterfaceBinding::validDevice($pair[0]) || !is_string($pair[1]) || !TextFormat::Ipv4Network->accepts($pair[1]));
	}

	private static function validInterfaces(array $interfaces): bool {
		foreach ($interfaces as $role => $device) {
			if (!is_string($role) || !InterfaceBinding::validRole($role) || $role === 'wan' || !is_string($device) || !InterfaceBinding::validDevice($device)) {
				return false;
			}
		}
		return count($interfaces) <= 64;
	}

	/**
	 * A DHCP WAN may have no address yet (no carrier, no lease): the rules translate to (device), which PF follows once
	 * the lease arrives, so the policy loads anyway as in 1.2. A static WAN must show its configured address.
	 * @param array<string, array{inet?: array}> $interfaces observed devices
	 */
	public function lacksAddress(array $interfaces, ?string $dhcpDevice): bool {
		if (!$this->base && !array_any($this->mappings, static fn(array $row): bool => ($row['interface'] ?? 'wan') === 'wan' && ($row['family'] ?? 'inet') !== 'inet6')) {
			// Nothing translates to the WAN address (a WAN without IPv4).
			return false;
		}
		return $this->device !== $dhcpDevice && ($interfaces[$this->device]['inet'] ?? []) === [];
	}

	public function render(): string {
		return $this->text;
	}

	public function input(): array {
		$input = ['device' => $this->device, 'network' => $this->network];
		if ($this->mode !== 'automatic') {
			$input += ['mode' => $this->mode, 'mappings' => $this->mappings];
			if ($this->tables->members) {
				$input['addresses'] = $this->tables->members;
			}
			if ($this->tables->portSets) {
				$input['ports'] = $this->tables->portSets;
			}
		}
		if ($this->extra !== []) {
			$input['extra'] = $this->extra;
		}
		if ($this->interfaces !== []) {
			$input['interfaces'] = $this->interfaces;
		}
		if (!$this->base) {
			$input['base'] = false;
		}
		return $input;
	}

	public static function fromInput(mixed $input): ?self {
		if ($input === null) {
			return null;
		}
		if (!is_array($input) || !is_string($input['device'] ?? null) || !is_string($input['network'] ?? null)
			|| array_diff(array_keys($input), ['device', 'network', 'mode', 'mappings', 'addresses', 'ports', 'extra', 'interfaces', 'base'])
			|| (array_diff(array_keys($input), ['device', 'network', 'extra', 'base']) !== []
				&& (!in_array($input['mode'] ?? null, ['hybrid', 'manual'], true) || !is_array($input['mappings'] ?? null)))
			|| (array_key_exists('extra', $input) && (!is_array($input['extra']) || !$input['extra']))
			|| (array_key_exists('interfaces', $input) && (!is_array($input['interfaces']) || !$input['interfaces']))
			|| (array_key_exists('base', $input) && $input['base'] !== false)
			|| (array_key_exists('addresses', $input) && (!is_array($input['addresses']) || !$input['addresses']))
			|| (array_key_exists('ports', $input) && (!is_array($input['ports']) || !$input['ports']))) {
			throw new InvalidArgumentException('Invalid saved outbound NAT input.');
		}
		return new self($input['device'], $input['network'], $input['mode'] ?? 'automatic', $input['mappings'] ?? [],
			$input['addresses'] ?? [], $input['ports'] ?? [], $input['extra'] ?? [], $input['interfaces'] ?? [], $input['base'] ?? true);
	}

	public static function mode(DOMDocument $doc): string {
		return OutboundMappings::draft($doc)['mode'];
	}

	public static function revision(string $mode): string {
		if (!in_array($mode, self::MODES, true)) {
			throw new InvalidArgumentException('Unknown outbound NAT mode.');
		}
		return hash('sha256', "freesense-outbound-nat-v1\n" . $mode);
	}

	public static function change(ConfigurationStore $store, string $revision, string $mode, ?callable $authorize = null): array {
		return $store->editDocument(static function (DOMDocument $doc) use ($revision, $mode, $authorize): array {
			if ($authorize !== null) {
				$authorize($doc);
			}
			$current = OutboundMappings::draft($doc);
			$rows = $current['mappings'];
			// 1.2: switching from generated rules to manual writes them out as ordinary mappings to start from.
			if ($mode === 'manual' && in_array($current['mode'], ['automatic', 'hybrid'], true) && $revision === $current['revision']) {
				$rows = [...$rows, ...OutboundMappings::generated($doc, $rows)];
			}
			return array_diff_key(OutboundMappings::save($doc, $revision, $mode, $rows), ['mappings' => true]);
		});
	}

	public static function resolve(DOMDocument $doc, string $mode, ?InterfaceBinding $lan, ?array $rows = null): ?self {
		$input = self::plan($doc,$mode,$lan,$rows);
		$sources = HostnameAliases::sources($input['addresses'] ?? []);
		return self::fromPlan($input,$sources ? HostnameAliases::resolve($sources) : null);
	}

	public static function fromPlan(?array $input, ?HostnameAliases $dns): ?self {
		if (isset($input['addresses']) && $dns !== null) $input['addresses'] = $dns->bind($input['addresses']);
		return self::fromInput($input);
	}

	/**
	 * The source network of the base LAN-to-WAN rule. A LAN addressed by DHCP has no saved network: it is an uplink itself (1.2),
	 * and only the firewall's own loopback network is left for the base rule.
	 */
	public static function lanNetwork(InterfaceBinding $lan): string {
		return trim($lan->field('ipaddr') ?? '') === 'dhcp' ? self::LOOPBACK_NETWORK : $lan->configuredIpv4Network();
	}

	/** Read operator expressions before the common firewall resolution step. A null LAN is a single-interface appliance. */
	public static function plan(DOMDocument $doc, string $mode, ?InterfaceBinding $lan, ?array $rows = null): ?array {
		self::revision($mode);
		if ($mode === 'disabled') {
			return null;
		}
		$rows ??= OutboundMappings::draft($doc)['mappings'];
		$active = $mode === 'automatic' ? [] : array_values(array_filter($rows, static fn(array $row): bool => $row['enabled']));
		if ($mode === 'manual' && !$active) {
			return null;
		}
		if ($lan === null) {
			// One interface: nothing to translate between (the 1.2 console removed NAT with the LAN).
			if ($active !== []) {
				throw new InvalidArgumentException('Outbound NAT mappings need a LAN interface. A single-interface appliance translates nothing.');
			}
			return null;
		}
		$wan = InterfaceBinding::forRole($doc, 'wan');
		$network = self::lanNetwork($lan);
		$input = ['device'=>$wan->device, 'network'=>$network];
		$uplinks = Uplinks::devices($doc);
		$extra = $mode === 'manual' ? [] : self::extraRules($doc, $uplinks, $wan->device, $network);
		$interfaces = [];
		foreach ($active as $row) {
			foreach (OutboundMapping::fromFields($row)->roles() as $role) {
				try {
					$interfaces[$role] = InterfaceBinding::forRole($doc, $role)->device;
				} catch (InvalidArgumentException) {
					throw new InvalidField('interface', 'A mapping names an interface that is not assigned.');
				}
			}
		}
		ksort($interfaces, SORT_STRING);
		$base = isset($uplinks['wan']);
		// A WAN without IPv4 and nothing else to translate: no outbound NAT at all.
		if (!$base && $extra === [] && !$active) {
			return null;
		}
		$tail = ($extra === [] ? [] : ['extra' => $extra]) + ($interfaces === [] ? [] : ['interfaces' => $interfaces]) + ($base ? [] : ['base' => false]);
		return !$active ? $input + $tail : $input + ['mode'=>$mode, 'mappings'=>$active] + OutboundMappings::aliases($doc,$active) + $tail;
	}

	/**
	 * Every internal network (static routes behind internal interfaces and VPN client networks too, as 1.2) on every uplink,
	 * without the base LAN-to-WAN rule. VPN networks to the WAN are already translated by their own policies.
	 * @param array<string,string> $uplinks
	 * @return list<array{0:string,1:string}>
	 */
	private static function extraRules(DOMDocument $doc, array $uplinks, string $wanDevice, string $lanNetwork): array {
		$sources = array_values(Uplinks::internalNetworks($doc));
		$vpn = [...(OpenVpnPolicy::fromDocument($doc)?->input['networks'] ?? []), ...(PppServerPolicy::fromDocument($doc)?->input['networks'] ?? [])];
		$extra = [];
		foreach ($uplinks as $device) {
			foreach ($device === $wanDevice ? $sources : array_values(array_unique([...$sources, ...$vpn])) as $source) {
				if ($device !== $wanDevice || $source !== $lanNetwork) {
					$extra[] = [$device, $source];
				}
			}
		}
		return $extra;
	}
}
