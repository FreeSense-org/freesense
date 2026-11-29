<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\Dns\ResolverListener;
use FreeSense\Dns\ResolverOptions;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Vpn\OpenVpn\TunnelMath;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use DomainException;

/**
 * The 2.0 resolver refuses a section with any element it does not know, so every 1.2 `unbound` element is converted, dropped
 * as a default, or listed. Each element is added only if the resolver still accepts the section with it.
 */
final class ResolverConverter implements SectionConverter {
	private const array FLAGS = ['enable', 'dnssec', 'regdhcp', 'regdhcpstatic', 'regovpnclients', 'forward_tls_upstream', 'edns'];

	/** Values that mean the 2.0 behaviour. */
	private const array DEFAULTS = ['sslport' => null, 'python_order' => null, 'python_script' => null];

	private const array NAMES = ['custom_options' => 'Custom options', 'python' => 'Python module'];

	/** The decoded 1.2 custom options of the file being converted. */
	private string $options = '';

	/** Custom options that turn clients away are access control; anything else is a function the operator may do without. */
	private function refusals(ImportContext $context, string $message, string $label): void {
		preg_match('/^\s*access-control(?:-view|-tag)?:.*\b(?:deny|refuse)(?:_non_local)?\b/mi', $this->options) === 1
			? $context->lost(ImportContext::ACCESS, "$message They refuse clients; in 1.2, move that to Access Lists.")
			: $context->unsupported("$message Names or answers they blocked are no longer blocked.");
	}

	public function sections(): array {
		return ['unbound'];
	}

	public function convert(ImportContext $context): void {
		$source = $context->section('unbound');
		if ($source === null) {
			return;
		}
		$target = $context->targetSection('unbound');
		$this->listeners($context, $source, $target);
		$this->outgoing($context, $source, $target);
		$this->listener($context, $source, $target);
		$forwarding = false;
		foreach (ImportContext::children($source) as $node) {
			$name = $node->tagName;
			$value = trim($node->textContent);
			if (in_array($name, ['active_interface', 'outgoing_interface', 'strictout', 'forward_tls_upstream', ...ResolverListener::ELEMENTS], true)) {
				continue;
			}
			if ($name === 'forwarding') {
				$forwarding = true;
				continue;
			}
			if (array_key_exists($name, self::DEFAULTS)) {
				if (self::DEFAULTS[$name] !== null && !in_array($value, self::DEFAULTS[$name], true)) {
					$context->unsupported('DNS Resolver: ' . self::NAMES[$name] . " \"" . ImportContext::plain($value, 40) . '" is not applied.');
				}
				continue;
			}
			$flag = in_array($name, self::FLAGS, true) || ResolverOptions::isFlag($name);
			if ($name === 'python') {
				$context->unsupported('DNS Resolver: ' . self::NAMES[$name] . ' is not available in 2.0.');
				continue;
			}
			if (!$flag && !ImportContext::populated($node)) {
				continue;
			}
			if ($name === 'custom_options') {
				$this->options = (string)base64_decode($value);
			}
			$copy = $name === 'acls' ? $this->accessList($context, $node) : $context->target->importNode($node, true);
			if ($flag) {
				$copy->textContent = '';
			}
			$this->add($context, $target, $copy, match ($name) {
				'hosts' => 'host override "' . ImportContext::text($node, 'host') . '.' . ImportContext::text($node, 'domain') . '"',
				'domainoverrides' => 'domain override "' . ImportContext::text($node, 'domain') . '"',
				'acls' => 'access list "' . ImportContext::text($node, 'aclname') . '"',
				default => 'setting "' . (self::NAMES[$name] ?? $name) . '"',
			});
		}
		// 1.2 minimised query names only when the element was there; 2.0 does unless told not to.
		if (!ImportContext::has($source, 'qname-minimisation')) {
			$context->element($target, ResolverOptions::QNAME_OFF);
		}
		if ($forwarding) {
			$this->forwarding($context, $source, $target);
		}
	}

	/** Listen port, SSL/TLS service and local zone type depend on each other, so they are checked together. */
	private function listener(ImportContext $context, DOMElement $source, DOMElement $target): void {
		$added = [];
		foreach (ImportContext::children($source) as $node) {
			if (in_array($node->tagName, ResolverListener::ELEMENTS, true) && ($node->tagName === 'enablessl' || trim($node->textContent) !== '')) {
				$added[] = $copy = $target->appendChild($context->target->importNode($node, true));
				if ($node->tagName === 'enablessl') {
					$copy->textContent = '';
				}
			}
		}
		try {
			$document = ConfigurationDocument::parse((string)$context->target->saveXML());
			$listener = ResolverSettings::fromDocument($document)->listener;
			if ($listener->tls) {
				$listener->material($document);
			}
		} catch (InvalidArgumentException | InvalidField | DomainException $error) {
			foreach ($added as $node) {
				$node->remove();
			}
			$context->unsupported('DNS Resolver: the listen port, SSL/TLS service and zone type settings are not applied: '
				. rtrim($error->getMessage(), '.') . '.');
		}
	}

	/** A pinned access list (aclid, aclname, aclaction, row/acl_network, row/mask) in the 2.0 element names. */
	private function accessList(ImportContext $context, DOMElement $source): DOMElement {
		$list = $context->target->createElement('acls');
		$field = static function (DOMElement $parent, string $name, string $value) use ($context): void {
			$parent->appendChild($context->target->createElement($name))->appendChild($context->target->createTextNode($value));
		};
		$name = ImportContext::text($source, 'aclname');
		$field($list, 'id', substr(hash('sha256', "freesense-import-1.2\0acl\0" . ImportContext::text($source, 'aclid') . "\0$name"), 0, 32));
		$field($list, 'name', ImportContext::plain($name, 80));
		$field($list, 'action', str_replace(' ', '_', str_replace('nonlocal', 'non_local', ImportContext::text($source, 'aclaction'))));
		$field($list, 'description', ImportContext::plain(ImportContext::text($source, 'description'), 256));
		foreach (ImportContext::children($source, 'row') as $row) {
			$address = ImportContext::text($row, 'acl_network');
			$mask = ImportContext::text($row, 'mask');
			// Unbound ignores host bits; a network that does not read stays as it is and is refused below.
			$network = $mask === '' ? $address : "$address/$mask";
			$entry = $list->appendChild($context->target->createElement('row'));
			$field($entry, 'network', $mask !== '' && TunnelMath::isSubnet($network) ? TunnelMath::fix($network) : $network);
			$field($entry, 'description', ImportContext::plain(ImportContext::text($row, 'description'), 128));
		}
		return $list;
	}

	/** The pinned "Network Interfaces": never more of them than 1.2 selected. Nothing selected meant all, as in 1.2. */
	private function listeners(ImportContext $context, DOMElement $source, DOMElement $target): void {
		[$kept, $dropped] = $this->selection($context, $source, 'active_interface');
		$context->element($target, 'active_interface', implode(',', $kept === [] ? [$dropped === [] ? ResolverInterfaces::ALL : ResolverInterfaces::LOCALHOST] : $kept));
		if ($dropped !== [] && ImportContext::has($source, 'enable')) {
			$context->unsupported('DNS Resolver: it does not answer on ' . implode(', ', $dropped) . ', which 2.0 cannot select.');
		}
	}

	/** The pinned "Outgoing Network Interfaces" and strict binding. Queries must not start leaving elsewhere. */
	private function outgoing(ImportContext $context, DOMElement $source, DOMElement $target): void {
		[$kept, $dropped] = $this->selection($context, $source, 'outgoing_interface');
		if ($kept !== [] && !in_array(ResolverInterfaces::ALL, $kept, true)) {
			$context->element($target, 'outgoing_interface', implode(',', $kept));
		}
		if (ImportContext::has($source, 'strictout')) {
			$context->element($target, 'strictout');
		}
		if ($dropped === [] || !ImportContext::has($source, 'enable')) {
			return;
		}
		$kept === []
			? $context->lost(ImportContext::ROUTING, 'DNS Resolver: queries left only through ' . implode(', ', $dropped)
				. ', which 2.0 cannot select. In 1.2, choose other Outgoing Network Interfaces.')
			: $context->unsupported('DNS Resolver: queries are no longer sent through ' . implode(', ', $dropped) . ', which 2.0 cannot select.');
	}

	/** @return array{list<string>,list<string>} the entries 2.0 can select, and the names of the others */
	private function selection(ImportContext $context, DOMElement $source, string $field): array {
		$list = array_values(array_unique(array_filter(array_map(trim(...), explode(',', ImportContext::text($source, $field))),
			static fn(string $item): bool => $item !== '')));
		if (in_array(ResolverInterfaces::ALL, $list, true)) {
			return [[ResolverInterfaces::ALL], []];
		}
		$offered = ResolverInterfaces::choices(ConfigurationDocument::parse((string)$context->target->saveXML()));
		$kept = $dropped = [];
		foreach ($list as $item) {
			$role = str_starts_with($item, '_lloc') ? substr($item, 5) : $item;
			// A disabled interface stays selected: it contributes no address until it is enabled again, as in 1.2.
			if (ResolverInterfaces::valid($item) && (isset($offered[$item])
				|| ImportContext::find($context->target->documentElement, "interfaces/$role") !== null)) {
				$kept[] = $item;
			} else {
				$dropped[] = $context->interfaceName($item);
			}
		}
		return [$kept, $dropped];
	}

	/** 1.2 forwarding mode uses the System DNS servers; 2.0 keeps its forwarders in the resolver section. */
	private function forwarding(ImportContext $context, DOMElement $source, DOMElement $target): void {
		$tls = ImportContext::has($source, 'forward_tls_upstream');
		$added = 0;
		foreach ($context->entries('system/dnsserver') as $index => $server) {
			$address = trim($server->textContent);
			if ($address === '') {
				continue;
			}
			$host = ImportContext::text($context->section('system'), 'dns' . ($index + 1) . 'host');
			$node = $context->target->createElement('forwarder');
			$node->appendChild($context->target->createTextNode($tls && $host !== '' ? "$address#$host" : $address));
			$added += $this->add($context, $target, $node, "forwarder \"$address\"") ? 1 : 0;
		}
		if ($added === 0) {
			$context->unsupported('DNS Resolver: forwarding mode has no fixed DNS server (servers learned from the ISP cannot be used); the resolver resolves by itself.');
			return;
		}
		if ($tls) {
			$this->add($context, $target, $context->target->createElement('forward_tls_upstream'), 'DNS over TLS forwarding');
		}
		if (ImportContext::has($context->section('system'), 'dnsallowoverride')) {
			$context->note('The resolver forwards to the configured DNS servers only, not to servers learned from the ISP.');
		}
	}

	private function add(ImportContext $context, DOMElement $target, DOMElement $node, string $label): bool {
		$target->appendChild($node);
		try {
			ResolverSettings::fromDocument(ConfigurationDocument::parse((string)$context->target->saveXML()));
			return true;
		} catch (InvalidArgumentException | InvalidField | DomainException $error) {
			$node->remove();
			$message = "DNS Resolver: the $label is not applied: " . rtrim($error->getMessage(), '.') . '.';
			if ($node->tagName === 'custom_options') {
				$this->refusals($context, $message, $label);
				return false;
			}
			$node->tagName === 'acls' && preg_match('/\A(?:deny|refuse)/', ImportContext::text($node, 'action')) === 1
				? $context->lost(ImportContext::ACCESS, "$message It refuses clients; in 1.2, rewrite or remove it.") : $context->unsupported($message);
			return false;
		}
	}
}
