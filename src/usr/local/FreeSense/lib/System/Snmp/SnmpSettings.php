<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Snmp;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\ApplianceTopology;

/**
 * The base SNMP daemon (bsnmpd) settings in the pinned 1.2 `snmpd` elements. This is the System service of Services > SNMP;
 * the Optional NET-SNMP package has its own section and is not touched. The daemon is off until the operator enables it.
 */
final readonly class SnmpSettings {
	/** Modules in the order of the page; `bridge` is stored by 1.2 but not offered on the page. */
	public const array MODULES = ['mibii' => 'MibII', 'netgraph' => 'Netgraph', 'pf' => 'PF', 'hostres' => 'Host Resources', 'ucd' => 'UCD',
		'regex' => 'Regex'];
	public const array PROTOCOLS = ['inet4' => 'IPv4', 'inet6' => 'IPv6', 'inet46' => 'IPv4+IPv6'];
	public const array TEXTS = ['syslocation', 'syscontact', 'rocommunity', 'trapserver', 'trapserverport', 'trapstring', 'pollport', 'ipprotocol'];

	/**
	 * @param array<string,string> $texts
	 * @param array<string,bool> $modules
	 * @param list<string> $bind `all`, interface roles, `lo0` or `_vip` identifiers
	 */
	private function __construct(public bool $configured, public bool $enabled, public bool $traps, public array $texts,
		public array $modules, public array $bind) {}

	public static function fromDocument(DOMDocument $document): self {
		$path = new DOMXPath($document);
		$section = $path->query('/*/snmpd')?->item(0);
		$configured = $section !== null && trim($section->textContent) !== '';
		$on = static function (string $query) use ($path): bool {
			$node = $path->query($query)?->item(0);
			return $node !== null && !in_array(strtolower(trim($node->textContent)), ['false', 'no', 'off', 'disabled', '0'], true);
		};
		$texts = [];
		foreach (self::TEXTS as $name) $texts[$name] = (string)$path->evaluate("string(/*/snmpd/$name)");
		$texts['pollport'] = trim($texts['pollport']) !== '' ? trim($texts['pollport']) : '161';
		$texts['trapserverport'] = trim($texts['trapserverport']) !== '' ? trim($texts['trapserverport']) : '162';
		$texts['ipprotocol'] = isset(self::PROTOCOLS[$texts['ipprotocol']]) ? $texts['ipprotocol'] : 'inet4';
		$modules = [];
		$stored = $path->query('/*/snmpd/modules')?->length > 0;
		foreach ([...array_keys(self::MODULES), 'bridge'] as $module) {
			$modules[$module] = !$stored || $on("/*/snmpd/modules/$module");
		}
		$bind = array_values(array_filter(array_map('trim', explode(',', (string)$path->evaluate('string(/*/snmpd/bindip)'))), strlen(...)));
		// 1.2 treats an empty choice as All. Before anything is saved, 2.0 offers LAN, so enabling never opens WAN by itself.
		// A single-interface appliance offers its only interface, where the firewall still needs a rule.
		if ($bind === []) $bind = $configured ? ['all'] : [ApplianceTopology::of($document)->managementRole ?? 'lan'];
		return new self($configured, $on('/*/snmpd/enable'), $on('/*/snmpd/trapenable'), $texts, $modules, $bind);
	}

	/** Characters that would end or extend the quoted value in the daemon's configuration file. */
	public static function safeText(string $value): bool {
		return preg_match('/["\\\\#\x00-\x1f\x7f]/', $value) !== 1 && !str_contains($value, '$(') && strlen($value) <= 255;
	}

	public static function validPort(string $port): bool {
		return preg_match('/\A[1-9][0-9]{0,4}\z/', $port) === 1 && (int)$port <= 65535;
	}
}
