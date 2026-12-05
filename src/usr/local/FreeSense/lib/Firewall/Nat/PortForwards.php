<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\ForwardAliases;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Gateways\Uplinks;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Own the ordered port_forwards section and resolve its saved LAN and WAN independently of live PF. */
final class PortForwards {
	public const int MAX_FORWARDS = 4096;
	private const array DYNAMIC4 = ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'];

	private static function section(DOMDocument $doc): ?DOMElement {
		$sections = (new DOMXPath($doc))->query('/freesense/*[local-name()="port_forwards"]');
		if ($sections->length > 1) {
			throw new InvalidArgumentException('Expected only one port forward catalog.');
		}
		return $sections->item(0);
	}

	private static function stored(?DOMElement $section): array {
		$rows = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if ($entry->tagName !== 'forward' || count($rows) >= self::MAX_FORWARDS) {
				throw new InvalidArgumentException('Unexpected or excessive saved port forwards.');
			}
			$fields = [];
			foreach (XmlFields::elements($entry) as $field) {
				$key = $field->tagName;
				if (array_key_exists($key, $fields)) {
					throw new InvalidArgumentException('Repeated port forward field.');
				}
				$value = XmlFields::text($field);
				$fields[$key] = match ($key) {
					'enabled', 'destination_not', 'source_not', 'no_redirect', 'no_sync' => match ($value) { 'true' => true, 'false' => false, default => null },
					'public_port', 'public_port_end', 'target_port', 'source_port', 'source_port_end' =>
						preg_match('/\A[1-9][0-9]{0,4}\z/', $value) === 1 ? (int)$value : null,
					default => $value,
				};
			}
			$rows[] = $fields;
		}
		return self::normalize($rows);
	}

	private static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX_FORWARDS) {
			throw new InvalidField('forwards', 'Submit an ordered list of at most ' . self::MAX_FORWARDS . ' port forwards.');
		}
		$normalized = $seen = [];
		foreach ($rows as $row) {
			if (!is_array($row)) {
				throw new InvalidField('forwards', 'Each port forward must be an object.');
			}
			$forward = PortForward::fromFields($row);
			if (isset($seen[$forward->id])) {
				throw new InvalidField('id', 'A port forward identifier occurs more than once.');
			}
			$seen[$forward->id] = $forward;
			$normalized[] = $forward->fields();
		}
		return $normalized;
	}

	private static function family(array $row): string {
		return $row['family'] ?? NatSelector::INET;
	}

	/**
	 * A forward that permits its traffic leads to hosts behind the LAN. IPv4 needs a usable LAN host; IPv6 is checked against the
	 * static LAN prefix when there is one (a tracked or delegated prefix is not known before it arrives).
	 */
	private static function checkTargets(array $rows, string $lanCidr, ?string $lanCidr6, array $aliases): void {
		$network = LanAddress::network($lanCidr);
		[$router] = explode('/', $lanCidr, 2);
		[$router6, $bits6] = $lanCidr6 === null ? [null, null] : explode('/', $lanCidr6, 2);
		$prefix6 = $router6 === null ? null : IpLiteral::parse($lanCidr6);
		foreach ($rows as $row) {
			// Where a translation only forward leads is for the firewall rules to decide.
			if (!$row['enabled'] || isset($row['filter'])) {
				continue;
			}
			$v6 = self::family($row) === NatSelector::INET6;
			$hosts = str_starts_with($row['target'], '@')
				? array_filter($aliases[substr($row['target'], 1)] ?? [],
					static fn(string $member): bool => ($ip = IpLiteral::parse($member)) !== null && $ip->version() === ($v6 ? 6 : 4))
				: [$row['target']];
			foreach ($hosts as $host) {
				if ($v6) {
					$ip = IpLiteral::parse($host);
					if ($prefix6 !== null && ($ip->prefix !== null || !$ip->overlaps($prefix6) || inet_pton($host) === inet_pton($router6))) {
						throw new InvalidField('target', 'Select an IPv6 host inside the LAN prefix other than the router, or let the firewall rules decide.');
					}
				} elseif ($host === $router || !LanAddress::isHostOnNetwork($host, $network)) {
					throw new InvalidField('target', 'Select a usable host on the saved LAN other than the router.');
				}
			}
		}
	}

	/** Validate the closed rows of a candidate using its saved LAN binding during replay. */
	public static function validateRows(array $rows, string $lanCidr, array $sets = [], ?string $lanCidr6 = null): array {
		$normalized = self::normalize($rows);
		ForwardAliases::fromInput($sets, $normalized)->checkReservations($normalized);
		self::checkTargets($normalized, $lanCidr, $lanCidr6, $sets['addresses'] ?? []);
		return $normalized;
	}

	private static function snapshot(DOMDocument $doc, array $rows, ForwardAliases $aliases): array {
		$inputs = [StaticNatLinks::revisionInput($doc), $rows];
		if ($aliases->input) {
			$inputs[] = $aliases->input;
		}
		$ips = array_column($rows, 'public_vip') ? self::publicAddresses($rows, VirtualIps::choices($doc, 'wan')) : [];
		if ($ips) $inputs[] = $ips;
		$encoded = json_encode($inputs, JSON_THROW_ON_ERROR);
		return ['revision' => hash('sha256', "freesense-port-forwards-v1\n" . $encoded), 'forwards' => $rows] + ($ips ? ['public_vips'=>$ips] : []);
	}

	/** @return array<string,string> the selected WAN virtual addresses, each of the family of the forwards that use it */
	private static function publicAddresses(array $rows, array $vips): array {
		$selected = [];
		foreach ($rows as $row) {
			$id = $row['public_vip'] ?? null;
			if ($id === null) {
				continue;
			}
			$vip = $vips[$id] ?? null;
			if (($vip['role'] ?? null) !== 'wan' || str_contains($vip['address'], ':') !== (self::family($row) === NatSelector::INET6)) {
				throw new InvalidField('public_vip', 'Select a virtual address of the WAN in the address family of the forward.');
			}
			$selected[$id] = $vip['address'];
		}
		ksort($selected, SORT_STRING);
		return $selected;
	}

	public static function requirePublicIps(DOMDocument $doc, array $proposed): void {
		$rows = self::stored(self::section($doc));
		if (!array_column($rows, 'public_vip')) return;
		$old = self::publicAddresses($rows, VirtualIps::choices($doc, 'wan'));
		$new = self::publicAddresses($rows, array_column($proposed, null, 'id'));
		if ($new !== $old) throw new InvalidField('address', 'A saved port forward still references this WAN address.');
	}

	/** The saved rows without resolving anything that depends on aliases or interfaces. */
	public static function rows(DOMDocument $doc): array {
		return self::stored(self::section($doc));
	}

	public static function draft(DOMDocument $doc): array {
		$rows = self::stored(self::section($doc));
		$aliases = ForwardAliases::fromDocument($doc, $rows);
		$aliases->checkReservations($rows);
		return self::snapshot($doc, $rows, $aliases);
	}

	/** Return only the enabled policy and its required bindings. Disabled drafts survive readdressing. */
	public static function active(DOMDocument $doc): ?array {
		$rows = self::stored(self::section($doc));
		$aliases = ForwardAliases::fromDocument($doc, $rows);
		$aliases->checkReservations($rows);
		$enabled = array_values(array_filter($rows, static fn (array $row): bool => $row['enabled']));
		if ($enabled === []) {
			return null;
		}
		$bindings = self::links($doc, $enabled);
		$sets = $rows === $enabled ? $aliases->input : ForwardAliases::fromDocument($doc, $enabled)->input;
		self::checkTargets($enabled, $bindings['lan_cidr'], $bindings['lan_cidr6'] ?? null, $sets['addresses'] ?? []);
		$public = array_column($enabled, 'public_vip') ? self::publicAddresses($enabled, VirtualIps::choices($doc, 'wan')) : [];
		return $bindings + ['entries' => $enabled] + ($sets ? ['aliases' => $sets] : []) + ($public ? ['public_vips'=>$public] : []);
	}

	/**
	 * The saved links of the enabled forwards: a static LAN, the WAN with its static IPv4 address or none while it is assigned one
	 * dynamically or only IPv6 forwards use it (PF then follows the interface), the devices of every other interface the forwards
	 * name, the static LAN IPv6 prefix and the internal interfaces reflection answers on beside the LAN.
	 */
	private static function links(DOMDocument $doc, array $rows): array {
		$wan = InterfaceBinding::forRole($doc, 'wan');
		$lan = InterfaceBinding::forRole($doc, 'lan');
		$ipv4 = array_any($rows, static fn(array $row): bool => self::family($row) === NatSelector::INET);
		$ipv6 = array_any($rows, static fn(array $row): bool => self::family($row) === NatSelector::INET6);
		$address = strtolower(trim($wan->field('ipaddr') ?? ''));
		if (!in_array($address, self::DYNAMIC4, true) && ($ipv4 || !in_array($address, ['', 'none'], true))) {
			$links = StaticNatLinks::fromDocument($doc)->input;
		} else {
			$links = ['lan_device' => $lan->device, 'lan_cidr' => implode('/', $lan->configuredStaticIpv4()), 'wan_device' => $wan->device];
		}
		if ($ipv6 && ($prefix = self::staticPrefix6($lan)) !== null) {
			$links['lan_cidr6'] = $prefix;
		}
		$devices = [];
		foreach ($rows as $row) {
			foreach ([$row['interface'] ?? '', $row['source'] ?? '', $row['destination'] ?? '', $row['target'] ?? ''] as $value) {
				if (preg_match('/\A(?:(?:network|address):)?(opt[1-9][0-9]*)\z/', $value, $match) === 1) {
					$devices[$match[1]] = InterfaceBinding::forRole($doc, $match[1])->device;
				}
			}
		}
		ksort($devices, SORT_STRING);
		$internal = self::internalLinks($doc, $ipv6);
		return $links + ($devices === [] ? [] : ['devices' => $devices]) + ($internal === [] ? [] : ['internal' => $internal]);
	}

	private static function staticPrefix6(InterfaceBinding $binding): ?string {
		$ip = IpLiteral::parse((string)$binding->field('ipaddrv6'));
		$bits = (string)$binding->field('subnetv6');
		return $ip?->version() === 6 && $ip->prefix === null && preg_match('/\A(?:[1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])\z/', $bits) === 1
			? $ip->selector() . '/' . $bits : null;
	}

	/**
	 * Reflection beside the LAN (1.2 reflects on every interface without a gateway): [device, IPv4 network or "", has IPv6]. The
	 * LAN is listed only for its IPv6 side. IPv6 networks are not recorded: PF follows the interface, so a delegated prefix may
	 * change.
	 * @return list<array{0:string,1:string,2:bool}>
	 */
	private static function internalLinks(DOMDocument $doc, bool $ipv6): array {
		$networks = Uplinks::internalNetworks($doc);
		$uplinks = Uplinks::devices($doc);
		$links = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			if ($role === 'wan' || isset($uplinks[$role])) {
				continue;
			}
			$has6 = $ipv6 && !in_array(strtolower(trim($binding->field('ipaddrv6') ?? '')), ['', 'none'], true);
			$network = $role === 'lan' ? '' : ($networks[$role] ?? '');
			if ($network !== '' || $has6) {
				$links[] = [$binding->device, $network, $has6];
			}
		}
		return $links;
	}

	/** Refuse catalog edits which invalidate an enabled or disabled NAT reservation. */
	public static function checkCatalog(DOMDocument $doc, AliasCatalog $kind, AliasGraph $proposed): void {
		$rows = self::stored(self::section($doc));
		if ($rows !== []) {
			ForwardAliases::fromDocument($doc, $rows, $kind, $proposed)->checkReservations($rows);
		}
	}

	/** Compare and edit inside the caller's ConfigurationStore::editDocument transaction. */
	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		if (preg_match('/\A[a-f0-9]{64}\z/', $revision) !== 1) {
			throw new InvalidField('revision', 'Expected a port forward revision.');
		}
		$section = self::section($doc);
		$current = self::draft($doc);
		if (!hash_equals($current['revision'], $revision)) {
			throw new DomainException('Port forwards or their interface assignments changed. Refresh before saving.');
		}
		$rows = self::normalize($rows);
		$local = array_column(array_values(VirtualIps::choices($doc)), 'address');
		$permitting = array_filter($rows, static fn(array $row): bool => !isset($row['filter']));
		if (array_intersect($local, array_column($permitting, 'target'))) {
			throw new InvalidField('target', 'The redirect target must be a LAN host distinct from a firewall IP Alias.');
		}
		if (array_column($rows, 'public_vip')) self::publicAddresses($rows, VirtualIps::choices($doc, 'wan'));
		$aliases = ForwardAliases::fromDocument($doc, $rows);
		$aliases->checkReservations($rows);
		$enabled = array_values(array_filter($rows, static fn(array $row): bool => $row['enabled']));
		if ($enabled !== []) {
			$links = self::links($doc, $enabled);
			self::checkTargets($rows, $links['lan_cidr'], $links['lan_cidr6'] ?? null, $aliases->input['addresses'] ?? []);
		}
		if ($rows === $current['forwards']) {
			return $current;
		}
		$replacement = $doc->createElement('port_forwards');
		foreach ($rows as $row) {
			$entry = $replacement->appendChild($doc->createElement('forward'));
			foreach ($row as $key => $value) {
				$text = is_bool($value) ? ($value ? 'true' : 'false') : (string)$value;
				$entry->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($text));
			}
		}
		if ($section === null) {
			$doc->documentElement->appendChild($replacement);
		} else {
			$doc->documentElement->replaceChild($replacement, $section);
		}
		return self::snapshot($doc, $rows, $aliases);
	}
}
