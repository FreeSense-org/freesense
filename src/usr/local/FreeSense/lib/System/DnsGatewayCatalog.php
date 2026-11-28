<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DOMDocument;
use DomainException;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use InvalidArgumentException;

/**
 * The gateways a DNS server can be pinned to, and the directly connected networks such a server must not be reached through.
 * Built from the saved routing configuration, never from live state, so validation is repeatable.
 */
final readonly class DnsGatewayCatalog {
	/**
	 * @param array<string,array{address:string,family:int,role:string,device:?string}> $gateways keyed by gateway name
	 * @param list<string> $connected directly connected networks as CIDR text
	 */
	public function __construct(public array $gateways = [], private array $connected = []) {}

	public static function fromDocument(DOMDocument $document): self {
		try {
			$links = RoutingLinks::fromDocument($document);
			$definitions = StaticRouting::definitions($document);
		} catch (InvalidArgumentException | DomainException) {
			return new self();
		}
		$connected = [];
		foreach ($links->links as $families) {
			// The routing links carry the network with or without its prefix, depending on the address family.
			foreach ($families as $link) $connected[] = str_contains($link['network'], '/') ? $link['network'] : $link['network'] . '/' . $link['prefix'];
		}
		$gateways = [];
		foreach ([...array_values($links->defaults), ...array_filter($definitions['gateways'], static fn(array $row): bool => $row['enabled'])] as $row) {
			$ip = IpLiteral::parse($row['address']);
			if ($ip === null) continue;
			$family = $ip->version();
			$gateways[$row['name']] = ['address' => $row['address'], 'family' => $family, 'role' => $row['role'],
				'device' => $links->links[$row['role']][$family]['device'] ?? null];
		}
		return new self($gateways, array_values(array_unique($connected)));
	}

	/** @return array<string,string> gateway name => option label */
	public function labels(): array {
		$labels = [];
		foreach ($this->gateways as $name => $gateway) {
			$labels[$name] = $name . ' - ' . strtoupper($gateway['role']) . ' - ' . $gateway['address'];
		}
		return $labels;
	}

	public function has(string $name): bool {
		return isset($this->gateways[$name]);
	}

	public function family(string $name): ?int {
		return $this->gateways[$name]['family'] ?? null;
	}

	/** The next hop as the routing table takes it: a link-local IPv6 gateway carries the scope of its interface. */
	public function nextHop(string $name): ?string {
		$gateway = $this->gateways[$name] ?? null;
		if ($gateway === null) return null;
		$ip = IpLiteral::parse($gateway['address']);
		$linkLocal = $ip !== null && $gateway['family'] === 6 && $ip->overlaps(IpLiteral::parse('fe80::/10'));
		return $linkLocal && $gateway['device'] !== null ? $gateway['address'] . '%' . $gateway['device'] : $gateway['address'];
	}

	/** The directly connected network that contains this address, when there is one. */
	public function connectedNetwork(string $address): ?string {
		$ip = IpLiteral::parse($address);
		if ($ip === null) return null;
		foreach ($this->connected as $network) {
			$candidate = IpLiteral::parse($network);
			if ($candidate !== null && $candidate->version() === $ip->version() && $ip->overlaps($candidate)) return $network;
		}
		return null;
	}
}
