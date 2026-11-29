<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\ResolverOptions;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use DomainException;

/**
 * The 2.0 resolver refuses a section with any element it does not know, so every 1.2 `unbound` element is converted, dropped
 * as a default, or listed. Each element is added only if the resolver still accepts the section with it.
 */
final class ResolverConverter implements SectionConverter {
	private const array FLAGS = ['enable', 'dnssec', 'regdhcp', 'regdhcpstatic', 'forward_tls_upstream', 'edns'];

	/** Values that mean the 2.0 behaviour. */
	private const array DEFAULTS = ['port' => ['', '53'], 'outgoing_interface' => ['', 'all'], 'system_domain_local_zone_type' => ['', 'transparent'],
		'sslport' => null, 'sslcertref' => null, 'python_order' => null, 'python_script' => null];

	private const array NAMES = ['custom_options' => 'Custom options', 'enablessl' => 'DNS over TLS server for clients',
		'python' => 'Python module', 'port' => 'Listen port', 'outgoing_interface' => 'Outgoing network interfaces',
		'system_domain_local_zone_type' => 'System domain local zone type', 'strictout' => 'Strict outgoing interface binding',
		'regovpnclients' => 'Registration of OpenVPN clients'];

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
		$forwarding = false;
		foreach (ImportContext::children($source) as $node) {
			$name = $node->tagName;
			$value = trim($node->textContent);
			if ($name === 'active_interface' || $name === 'forward_tls_upstream') {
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
			$flag = in_array($name, self::FLAGS, true) || $name === ResolverOptions::MANUAL_ACCESS
				|| isset((ResolverOptions::DIRECTIVES + ResolverOptions::DNSSEC)[$name]);
			if (in_array($name, ['enablessl', 'python', 'strictout', 'regovpnclients'], true)) {
				$context->unsupported('DNS Resolver: ' . self::NAMES[$name] . ' is not available in 2.0.');
				continue;
			}
			if (!$flag && !ImportContext::populated($node)) {
				continue;
			}
			if ($name === 'custom_options') {
				$this->options = (string)base64_decode($value);
			}
			$copy = $context->target->importNode($node, true);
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
		if ($forwarding) {
			$this->forwarding($context, $source, $target);
		}
	}

	private function listeners(ImportContext $context, DOMElement $source, DOMElement $target): void {
		$list = array_values(array_filter(explode(',', ImportContext::text($source, 'active_interface')), static fn(string $item): bool => $item !== ''));
		$all = $list === [] || in_array('all', $list, true);
		$lan = $all || in_array('lan', $list, true);
		$context->element($target, 'active_interface', $lan ? 'lo0,lan' : 'lo0');
		$other = [];
		$interfaces = ImportContext::children($context->target->documentElement, 'interfaces')[0] ?? null;
		foreach ($interfaces === null ? [] : ImportContext::children($interfaces) as $interface) {
			$role = $interface->tagName;
			if (preg_match('/\Aopt[0-9]+\z/', $role) === 1 && ImportContext::has($interface, 'enable') && ($all || in_array($role, $list, true))) {
				$other[] = $context->interfaceName($role);
			}
		}
		foreach ($list as $item) {
			if (!in_array($item, ['all', 'lan', 'lo0'], true) && preg_match('/\Aopt[0-9]+\z/', $item) !== 1) {
				$other[] = $context->interfaceName($item);
			}
		}
		if ($other !== [] && ImportContext::has($source, 'enable')) {
			$context->unsupported('DNS Resolver: it answers on the LAN and the firewall itself only; clients of ' . implode(', ', array_unique($other)) . ' get no answers.');
		}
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
			$node->tagName === 'acls' && preg_match('/\A(?:deny|refuse)/', ImportContext::text($node, 'aclaction')) === 1
				? $context->lost(ImportContext::ACCESS, "$message It refuses clients; in 1.2, rewrite or remove it.") : $context->unsupported($message);
			return false;
		}
	}
}
