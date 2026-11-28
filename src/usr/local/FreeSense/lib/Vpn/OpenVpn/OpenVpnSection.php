<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use InvalidArgumentException;

/**
 * The stored `/freesense/openvpn` section in the pinned 1.2 layout: `openvpn-server`, `openvpn-client` and `openvpn-csc`
 * records. A save replaces one record element (as the pinned config_set_path did) and leaves every other node of the
 * document as it is. Servers and clients are addressed by `vpnid`, overrides by their position (the pinned `id`).
 */
final readonly class OpenVpnSection {
	public function __construct(private DOMDocument $document) {}

	/** @return list<OpenVpnEntry> */
	public function entries(string $kind): array {
		self::requireKind($kind);
		$entries = [];
		foreach ($this->nodes($kind) as $node) {
			$entries[] = new OpenVpnEntry($kind, self::read($node));
		}
		return $entries;
	}

	public function find(string $kind, int $vpnid): ?OpenVpnEntry {
		foreach ($this->entries($kind) as $entry) {
			if ($entry->vpnid() === $vpnid && $vpnid > 0) {
				return $entry;
			}
		}
		return null;
	}

	/** A digest of the whole section, so an editor can tell another administrator changed it. */
	public function revision(): string {
		$all = [];
		foreach (OpenVpnEntry::KINDS as $kind) {
			$all[$kind] = array_map(static fn(OpenVpnEntry $entry): array => $entry->values, $this->entries($kind));
		}
		return hash('sha256', json_encode($all, JSON_THROW_ON_ERROR));
	}

	public function requireRevision(string $revision): void {
		if (!hash_equals($this->revision(), $revision)) {
			throw new DomainException('The OpenVPN settings changed. Reload the page and try again.');
		}
	}

	/** The lowest vpnid no server or client uses (openvpn_vpnid_next). */
	public function nextVpnid(): int {
		$used = [];
		foreach (['server', 'client'] as $kind) {
			foreach ($this->entries($kind) as $entry) {
				$used[$entry->vpnid()] = true;
			}
		}
		$vpnid = 1;
		while (isset($used[$vpnid])) {
			++$vpnid;
		}
		return $vpnid;
	}

	/**
	 * The vpnid of another enabled server or client listening on the same port (openvpn_port_used), or 0.
	 * TCP4 and TCP6 (UDP4 and UDP6) on specific interfaces do not conflict.
	 */
	public function portUsedBy(string $protocol, string $interface, string $port, int $self = 0): int {
		foreach ([...$this->entries('server'), ...$this->entries('client')] as $entry) {
			if ($entry->disabled() || ($self !== 0 && $entry->vpnid() === $self)) {
				continue;
			}
			$other = $entry->value('protocol');
			if ($interface !== 'any' && $entry->value('interface') !== 'any' && strlen($protocol) === 4 && strlen($other) === 4
				&& substr($protocol, 0, 3) === substr($other, 0, 3) && $protocol[3] !== $other[3]) {
				continue;
			}
			if ($port === $entry->value('local_port') && substr($protocol, 0, 3) === substr($other, 0, 3)
				&& ($interface === $entry->value('interface') || $interface === 'any' || $entry->value('interface') === 'any')) {
				return $entry->vpnid();
			}
		}
		return 0;
	}

	/** The first free port from 1194 (openvpn_port_next). */
	public function nextPort(string $protocol, string $interface = 'wan'): int {
		$port = 1194;
		while ($this->portUsedBy($protocol, $interface, (string)$port) !== 0) {
			++$port;
		}
		while ($this->portUsedBy($protocol, 'any', (string)$port) !== 0) {
			++$port;
		}
		return $port;
	}

	/** Whether a server or client already uses this IPv4 or IPv6 tunnel network (openvpn_is_tunnel_network_in_use). */
	public function tunnelNetworkInUse(string $network): bool {
		$field = str_contains($network, ':') ? 'tunnel_networkv6' : 'tunnel_network';
		foreach ([...$this->entries('server'), ...$this->entries('client')] as $entry) {
			if ($entry->value($field) !== '' && $entry->value($field) === $network) {
				return true;
			}
		}
		return false;
	}

	/** Whether the instance's device is assigned to an interface (openvpn_inuse). */
	public function assigned(string $kind, int $vpnid): bool {
		$device = ($kind === 'server' ? 'ovpns' : 'ovpnc') . $vpnid;
		return (new DOMXPath($this->document))->evaluate('count(/*/interfaces/*[if=' . DOMXPath::quote($device) . '])') > 0;
	}

	/**
	 * Insert or replace a server or client. The record keeps the given key order; `true` and `''` become an empty element,
	 * `null` and `false` leave the element out.
	 * @param array<string,string|bool|null> $record
	 */
	public function saveInstance(string $kind, array $record): void {
		if (!in_array($kind, ['server', 'client'], true) || !isset($record['vpnid']) || !preg_match('/\A[1-9][0-9]{0,4}\z/', (string)$record['vpnid'])) {
			throw new InvalidArgumentException('An OpenVPN instance needs a vpnid.');
		}
		foreach ($this->nodes($kind) as $node) {
			if ((self::read($node)['vpnid'] ?? '') === (string)$record['vpnid']) {
				$node->parentNode->replaceChild($this->build($kind, $record), $node);
				return;
			}
		}
		$this->append($kind, $this->build($kind, $record));
	}

	public function deleteInstance(string $kind, int $vpnid): void {
		foreach ($this->nodes($kind) as $node) {
			if ((self::read($node)['vpnid'] ?? '') === (string)$vpnid) {
				$node->parentNode->removeChild($node);
				return;
			}
		}
		throw new DomainException('The selected OpenVPN instance is unavailable.');
	}

	/** Replace the override at a position, or append it when the position is null. */
	public function saveOverride(?int $position, array $record): int {
		$nodes = $this->nodes('csc');
		$element = $this->build('csc', $record);
		if ($position === null) {
			$this->append('csc', $element);
			return count($nodes);
		}
		$node = $nodes[$position] ?? throw new DomainException('The selected client specific override is unavailable.');
		$node->parentNode->replaceChild($element, $node);
		return $position;
	}

	public function deleteOverride(int $position): void {
		$node = $this->nodes('csc')[$position] ?? throw new DomainException('The selected client specific override is unavailable.');
		$node->parentNode->removeChild($node);
	}

	/** @return list<DOMElement> */
	private function nodes(string $kind): array {
		$nodes = [];
		foreach ((new DOMXPath($this->document))->query('/*/openvpn/openvpn-' . $kind) ?: [] as $node) {
			if ($node instanceof DOMElement) {
				$nodes[] = $node;
			}
		}
		return $nodes;
	}

	/** @return array<string,string> */
	private static function read(DOMElement $node): array {
		$values = [];
		foreach ($node->childNodes as $child) {
			if ($child instanceof DOMElement && !array_key_exists($child->tagName, $values)) {
				$values[$child->tagName] = $child->textContent;
			}
		}
		return $values;
	}

	private function build(string $kind, array $record): DOMElement {
		$element = $this->document->createElement('openvpn-' . $kind);
		foreach ($record as $name => $value) {
			if ($value === null || $value === false) {
				continue;
			}
			if (!is_string($name) || preg_match('/\A[a-z][a-z0-9_-]{0,63}\z/', $name) !== 1 || !(is_string($value) || $value === true)) {
				throw new InvalidArgumentException('Invalid OpenVPN setting.');
			}
			$child = $this->document->createElement($name);
			if (is_string($value) && $value !== '') {
				$child->appendChild($this->document->createTextNode($value));
			}
			$element->appendChild($child);
		}
		return $element;
	}

	private function append(string $kind, DOMElement $element): void {
		$path = new DOMXPath($this->document);
		$section = $path->query('/*/openvpn')->item(0);
		if (!$section instanceof DOMElement) {
			$section = $this->document->documentElement->appendChild($this->document->createElement('openvpn'));
		}
		$last = null;
		foreach ($section->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'openvpn-' . $kind) {
				$last = $child;
			}
		}
		if ($last !== null) {
			$section->insertBefore($element, $last->nextSibling);
			return;
		}
		// Keep the pinned order of the lists: servers, then clients, then overrides.
		$order = ['openvpn-server' => 0, 'openvpn-client' => 1, 'openvpn-csc' => 2];
		foreach ($section->childNodes as $child) {
			if ($child instanceof DOMElement && ($order[$child->tagName] ?? -1) > $order['openvpn-' . $kind]) {
				$section->insertBefore($element, $child);
				return;
			}
		}
		$section->appendChild($element);
	}

	private static function requireKind(string $kind): void {
		if (!in_array($kind, OpenVpnEntry::KINDS, true)) {
			throw new InvalidArgumentException('Unknown OpenVPN record kind.');
		}
	}
}
