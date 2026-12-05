<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/**
 * EasyRule (1.2 `easyrule.inc`): block a host or pass one kind of traffic from the firewall log or the console, as one change
 * of the saved configuration. A block adds the host to the alias `EasyRuleBlockHosts<INTERFACE>` and puts one block rule per
 * address family for that alias on top of the policy; a pass appends a rule for the traffic. Both are saved drafts: the
 * operator applies them with the usual Apply Changes, so a rule is reported active only after native verification.
 */
final class EasyRule {
	public const string BLOCK_ALIAS = 'EasyRuleBlockHosts';
	public const string BLOCK_DESCRIPTION = 'Blocked via EasyRule';
	public const string PASS_DESCRIPTION = 'Passed via EasyRule';
	public const array PROTOCOLS = ['any', 'tcp', 'udp', 'icmp'];

	/**
	 * Block one address or network on an interface.
	 *
	 * @return array{alias: string, interface: string, host: string, added: bool, rules: int} what changed
	 */
	public static function block(ConfigurationStore $store, DOMDocument $document, string $host, string $interface, int $time): array {
		$host = self::address($host, 'host');
		$interface = self::interface($document, $interface);
		$name = self::BLOCK_ALIAS . strtoupper(self::label($document, $interface));
		$family = str_contains($host, ':') ? 'inet6' : 'inet';
		$catalog = AliasCatalog::Addresses;
		$draft = $catalog->draft($document);
		$existing = array_find($draft['aliases'], static fn(array $alias): bool => $alias['name'] === $name);
		$members = $existing['members'] ?? [];
		$added = !in_array($host, $members, true);
		if ($added) {
			$notes = $existing['details'] ?? array_fill(0, count($members), '');
			$members[] = $host;
			$notes[] = 'Entry added ' . gmdate('r', $time);
			$catalog->put($document, $draft['revision'], $name, $members, $existing['descr'] ?? self::BLOCK_DESCRIPTION, $notes);
		}
		$rules = 0;
		StoredPolicy::editDocument($store, $document, static function (array $saved) use ($name, $interface, $family, &$rules): array {
			$present = array_any($saved, static fn(array $rule): bool => ($rule['source'] ?? '') === '@' . $name && ($rule['interface'] ?? 'lan') === $interface
				&& ($rule['family'] ?? 'inet') === $family && ($rule['traffic'] ?? 'transit') === 'transit');
			if ($present) {
				return $saved;
			}
			++$rules;
			$block = ['enabled' => true, 'action' => 'block', 'source' => '@' . $name, 'destination' => 'any', 'interface' => $interface,
				'description' => self::BLOCK_DESCRIPTION];
			return [$family === 'inet' ? $block : $block + ['family' => 'inet6'], ...$saved];
		});
		return ['alias' => $name, 'interface' => $interface, 'host' => $host, 'added' => $added, 'rules' => $rules];
	}

	/**
	 * Pass traffic from a source to a destination, optionally one port, on an interface.
	 *
	 * @return array{interface: string, rules: int}
	 */
	public static function pass(ConfigurationStore $store, DOMDocument $document, string $interface, string $protocol, string $source,
		string $destination, ?int $port): array {
		$protocol = strtolower($protocol);
		$protocol = in_array($protocol, ['icmp6', 'icmpv6'], true) ? 'icmp' : $protocol;
		if (!in_array($protocol, self::PROTOCOLS, true)) {
			throw new InvalidField('protocol', 'Use any, tcp, udp or icmp.');
		}
		if ($port !== null && (!in_array($protocol, ['tcp', 'udp'], true) || $port < 1 || $port > 65535)) {
			throw new InvalidField('destination_port', 'A port from 1 to 65535 belongs to TCP or UDP.');
		}
		$interface = self::interface($document, $interface);
		$source = self::address($source, 'source', true);
		$destination = self::address($destination, 'destination', true);
		$v6 = array_filter([$source, $destination], static fn(string $value): bool => str_contains($value, ':'));
		$versions = count($v6) === 0 ? 'inet' : (count($v6) === count(array_filter([$source, $destination], static fn(string $value): bool => $value !== 'any')) ? 'inet6' : null);
		if ($versions === null) {
			throw new InvalidField('destination', 'Use addresses of one family for the source and the destination.');
		}
		$rule = ['enabled' => true, 'action' => 'pass', 'source' => $source, 'destination' => $destination, 'interface' => $interface,
			'description' => self::PASS_DESCRIPTION];
		if ($versions === 'inet6') {
			$rule['family'] = 'inet6';
		}
		if ($protocol !== 'any') {
			$rule['protocol'] = $protocol;
		}
		// Only echo requests, what most operators want and a safe choice (1.2).
		if ($protocol === 'icmp') {
			$rule['icmp_types'] = [$versions === 'inet6' ? 128 : 8];
		}
		if ($port !== null) {
			$rule['destination_port'] = $port;
		}
		StoredPolicy::editDocument($store, $document, static fn(array $saved): array => [...$saved, $rule]);
		return ['interface' => $interface, 'rules' => 1];
	}

	/** An address, a network or (when allowed) any, in the form rules store: brackets from a log line are dropped. */
	private static function address(string $value, string $field, bool $any = false): string {
		$value = trim(trim($value), '[]');
		if ($any && ($value === 'any' || $value === '')) {
			return 'any';
		}
		$canonical = IpLiteral::parse($value) === null ? null : AddressAliases::canonicalLiteral($value);
		if ($canonical === null) {
			throw new InvalidField($field, 'Use an IP address or a network such as 192.0.2.0/24.');
		}
		return $canonical;
	}

	/**
	 * The rule interface a name stands for: an assigned role (`wan`, `lan`, `opt1`), a rules tab (`openvpn`, `pppoe`), an
	 * interface group by name, or the device of an assigned role (`em0`), as a log line shows it.
	 */
	private static function interface(DOMDocument $document, string $name): string {
		$name = trim($name);
		$roles = [];
		try {
			$roles = InterfaceBinding::diagnosticAssignments($document);
		} catch (\InvalidArgumentException) {
		}
		if (isset($roles[strtolower($name)])) {
			return strtolower($name);
		}
		if (IngressLinks::builtin(strtolower($name))) {
			return strtolower($name);
		}
		foreach (InterfaceGroups::catalog($document) as $group) {
			if (strcasecmp($group->name, $name) === 0) {
				return 'group:' . $group->id;
			}
		}
		$role = array_search($name, $roles, true);
		if ($role !== false) {
			return (string)$role;
		}
		throw new InvalidField('interface', 'Choose an assigned interface, an interface group or a rules tab.');
	}

	/** What the alias name ends with: the role, or the name of the group. */
	private static function label(DOMDocument $document, string $interface): string {
		if (GroupLinks::validSelector($interface)) {
			foreach (InterfaceGroups::catalog($document) as $group) {
				if ('group:' . $group->id === $interface) {
					return $group->name;
				}
			}
		}
		return $interface;
	}
}
