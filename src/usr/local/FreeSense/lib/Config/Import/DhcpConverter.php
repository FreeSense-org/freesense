<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\GlobalSettings;
use FreeSense\Dhcp\ScopeOptions;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Dhcp\ServerInterfaces;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use DomainException;

/**
 * The 2.0 DHCPv4 server reads one scope per internal interface under the pinned element names. Convert the scopes, their
 * additional pools, the static mappings (whose identity fields 2.0 names differently) and the server-wide `kea` settings of
 * every interface 2.0 serves; list what cannot be applied. A scope is never enabled on an interface 2.0 does not serve, and a
 * pool or restriction that cannot be kept disables its scope's server instead of admitting more clients.
 */
final class DhcpConverter implements SectionConverter {
	/** Settings that decide who gets an address or may use the network. */
	private const array RESTRICTIONS = ['denyunknown', 'staticarp', 'mac_allow', 'mac_deny'];
	private const array MAPPING = ['mac' => 'mac', 'cid' => 'clientId', 'ipaddr' => 'address', 'hostname' => 'hostname', 'descr' => 'description',
		'earlydnsregpolicy' => 'registrationPolicy'];
	/** ISC-only settings the pinned Kea backend never read. */
	private const array UNUSED = ['ignorebootp', 'nonak', 'disablepingcheck', 'dhcpleaseinlocaltime', 'statsgraph', 'failover_peerip', 'omapi_port',
		'omapi_key', 'omapi_gen_key', 'omapi_key_algorithm', 'numberoptions', 'ddnsupdate', 'ddnsdomain', 'ddnsforcehostname', 'ddnsdomainprimary',
		'ddnsdomainprimaryport', 'ddnsdomainsecondary', 'ddnsdomainsecondaryport', 'ddnsdomainkeyname', 'ddnsdomainkeyalgorithm', 'ddnsdomainkey',
		'ddnsclientupdates', 'disableauthoritative'];
	/** The most static mappings read in one file: each is checked against the whole document. */
	private const int MOST_MAPPINGS = 2000;

	public function sections(): array {
		return ['dhcpd', 'kea'];
	}

	public function convert(ImportContext $context): void {
		$this->server($context);
		$section = $context->section('dhcpd');
		$scopes = $section === null ? [] : ImportContext::children($section);
		$mappings = array_sum(array_map(static fn(DOMElement $scope): int => count(ImportContext::children($scope, 'staticmap')), $scopes));
		if ($mappings > self::MOST_MAPPINGS) {
			throw new InvalidArgumentException('The file has more than ' . self::MOST_MAPPINGS . ' entries in dhcpd static mappings. Nothing was changed.');
		}
		$seen = [];
		foreach ($scopes as $scope) {
			$role = $scope->tagName;
			$enabled = ImportContext::has($scope, 'enable');
			if (isset($seen[$role]) || !InterfaceBinding::validInternalRole($role) || !isset($this->offered($context)[$role])) {
				$this->unserved($context, $scope, $enabled);
				continue;
			}
			$seen[$role] = true;
			$this->scope($context, $scope, $role, $enabled);
		}
	}

	private function offered(ImportContext $context): array {
		try {
			return ServerInterfaces::offered(ConfigurationDocument::parse((string)$context->target->saveXML()));
		} catch (InvalidArgumentException) {
			return [];
		}
	}

	private function unserved(ImportContext $context, DOMElement $scope, bool $enabled): void {
		// 1.2 ran a server only on an interface with a static IPv4 address.
		$static = filter_var(ImportContext::text($context->section('interfaces/' . $scope->tagName), 'ipaddr'), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
			&& ImportContext::has($context->section('interfaces/' . $scope->tagName), 'enable');
		if ($enabled && $static) {
			$context->unsupported('DHCP server on ' . $context->interfaceName($scope->tagName)
				. ': 2.0 serves DHCP only on internal interfaces with a static IPv4 address.');
		} elseif (ImportContext::populated($scope)) {
			$context->note('Settings of DHCP servers that did not run are not carried over.');
		}
	}

	/** The server-wide settings, one element at a time. */
	private function server(ImportContext $context): void {
		$source = $context->section('kea');
		if ($source === null) {
			return;
		}
		foreach (ImportContext::children($source) as $node) {
			if (!ImportContext::populated($node) && !in_array($node->tagName, ['dnsreg', 'earlydnsreg'], true)) {
				continue;
			}
			$target = $context->targetSection('kea');
			$copy = $target->appendChild($context->target->importNode($node, true));
			try {
				$document = ConfigurationDocument::parse((string)$context->target->saveXML());
				GlobalSettings::fromDocument($document);
				DhcpRegistration::global($document);
			} catch (InvalidArgumentException | InvalidField | DomainException $error) {
				$copy->remove();
				$context->unsupported('DHCP server settings: "' . $node->tagName . '" is not applied: ' . rtrim($error->getMessage(), '.') . '.');
			}
		}
	}

	private function scope(ImportContext $context, DOMElement $source, string $role, bool $enabled): void {
		$label = 'DHCP server on ' . $context->interfaceName($role);
		$target = $context->element($context->targetSection('dhcpd'), $role);
		$mappings = $pools = [];
		$dns = 0;
		$lost = [];
		foreach (ImportContext::children($source) as $node) {
			$name = $node->tagName;
			$value = trim($node->textContent);
			if ($name === 'enable') {
				continue;
			}
			if ($name === 'staticmap') {
				$mappings[] = $node;
			} elseif ($name === 'pool') {
				$pools[] = $node;
			} elseif ($name === 'range') {
				$this->range($context, $target, $node);
			} elseif (in_array($name, ['defaultleasetime', 'maxleasetime', 'registrationDomain', 'registrationPolicy', 'dnsregpolicy'], true)) {
				if ($value !== '') {
					$context->element($target, $name, $value);
				}
			} elseif ($name === 'earlydnsregpolicy') {
				if ($value !== '' && $value !== 'default') {
					$context->element($target, 'registrationPolicy', $value);
				}
			} elseif ($name === 'gateway') {
				if ($value !== '') {
					$context->element($target, $name, $value);
				}
			} elseif ($name === 'dnsserver') {
				if ($value !== '' && $dns++ < 4) {
					$context->element($target, $name, $value);
				} elseif ($value !== '') {
					$context->unsupported("$label: only four DNS servers are handed out; " . ImportContext::plain($value, 60) . ' is left out.');
				}
			} elseif (ScopeOptions::element($name, ScopeOptions::SCOPE) !== null) {
				if (!$this->option($context, $target, $node, $label, ScopeOptions::element($name, ScopeOptions::SCOPE))
					&& in_array($name, self::RESTRICTIONS, true)) {
					if ($enabled) {
						$lost[] = $name;
					}
				}
			} elseif (ImportContext::populated($node)) {
				in_array($name, self::UNUSED, true) ? $context->note('DHCP settings that the Kea server of 1.2 did not use are not carried over.')
					: $context->unsupported("$label: the setting \"$name\" is not applied.");
			}
		}
		foreach ($pools as $index => $pool) {
			$this->pool($context, $target, $pool, "$label, additional pool " . ($index + 1));
		}
		foreach ($lost as $name) {
			$context->lost(ImportContext::ACCESS, "$label: the access restriction \"$name\" cannot be applied. In 1.2, correct or remove it.");
		}
		if ($enabled) {
			$context->element($target, 'enable');
		}
		$error = $this->error($context);
		if ($error !== null) {
			$context->unsupported("$label cannot be applied and is left without settings: " . rtrim($error, '.') . '.');
			$section = $target->parentNode;
			$target->remove();
			if (ImportContext::children($section) === []) {
				$section->remove();
			}
			return;
		}
		foreach ($mappings as $index => $mapping) {
			$this->mapping($context, $target, $mapping, $role === 'lan' ? (string)$index : "$role\0$index");
		}
	}

	private function range(ImportContext $context, DOMElement $target, DOMElement $source): void {
		$range = $context->element($target, 'range');
		foreach (['from', 'to'] as $end) {
			if (ImportContext::text($source, $end) !== '') {
				$context->element($range, $end, ImportContext::text($source, $end));
			}
		}
		if (ImportContext::children($range) === []) {
			$range->remove();
		}
	}

	/** Copy one client option if it reads; returns false and lists it otherwise. */
	private function option(ImportContext $context, DOMElement $target, DOMElement $source, string $label, string $name): bool {
		if (!ImportContext::populated($source) && ScopeOptions::FIELDS[$name][1] !== 'flag' && $name !== 'denyUnknown') {
			return true;
		}
		$copy = $target->appendChild($context->target->importNode($source, true));
		try {
			ScopeOptions::read($target, [$name]);
			return true;
		} catch (InvalidArgumentException | InvalidField $error) {
			$copy->remove();
			$context->unsupported("$label: the setting \"{$source->tagName}\" is not applied: " . rtrim($error->getMessage(), '.') . '.');
			return false;
		}
	}

	/** A pool whose restrictions cannot be kept is left out entirely: without it no further client gets an address. */
	private function pool(ImportContext $context, DOMElement $scope, DOMElement $source, string $label): void {
		$pool = $context->element($scope, 'pool');
		foreach (ImportContext::children($source) as $node) {
			$name = $node->tagName;
			if ($name === 'range') {
				$this->range($context, $pool, $node);
			} elseif ($name === 'descr') {
				$context->element($pool, 'descr', ImportContext::plain(trim($node->textContent), 255));
			} elseif (($option = ScopeOptions::element($name, ScopeOptions::POOL)) !== null) {
				if (!$this->option($context, $pool, $node, $label, $option) && in_array($name, self::RESTRICTIONS, true)) {
					$pool->remove();
					$context->unsupported("$label is left out because its access restriction cannot be applied.");
					return;
				}
			} elseif (ImportContext::populated($node) && !in_array($name, self::UNUSED, true)) {
				$context->unsupported("$label: the setting \"$name\" is not applied.");
			}
		}
		$error = $this->error($context);
		if ($error !== null) {
			$pool->remove();
			$context->unsupported("$label is not imported: " . rtrim($error, '.') . '.');
		}
	}

	private function mapping(ImportContext $context, DOMElement $target, DOMElement $mapping, string $position): void {
		$label = 'DHCP static mapping "' . (ImportContext::text($mapping, 'mac') ?: ImportContext::text($mapping, 'cid')) . '"';
		$node = $context->element($target, 'staticmap');
		$context->element($node, 'id', substr(hash('sha256', "freesense-import-1.2\0staticmap\0$position"), 0, 32));
		foreach (ImportContext::children($mapping) as $child) {
			$name = $child->tagName;
			if (isset(self::MAPPING[$name])) {
				$value = trim($child->textContent);
				if ($value !== '' && !($name === 'earlydnsregpolicy' && $value === 'default')) {
					$context->element($node, self::MAPPING[$name], $name === 'descr' ? ImportContext::plain($value, 255) : $value);
				}
			} elseif (($option = ScopeOptions::element($name, ScopeOptions::MAPPING)) !== null) {
				$this->option($context, $node, $child, $label, $option);
			} elseif (ImportContext::populated($child)) {
				in_array($name, [...self::UNUSED, 'filename32', 'filename64', 'filename32arm', 'filename64arm', 'uefihttpboot', 'nextserver'], true)
					? $context->note('DHCP settings that the Kea server of 1.2 did not use are not carried over.')
					: $context->unsupported("$label: the setting \"$name\" is not applied.");
			}
		}
		$error = $this->error($context);
		if ($error !== null) {
			$node->remove();
			$context->unsupported("$label is not imported: " . rtrim($error, '.') . '.');
		}
	}

	private function error(ImportContext $context): ?string {
		try {
			$document = ConfigurationDocument::parse((string)$context->target->saveXML());
			ScopeSettings::all($document);
			ServerConfig::fromSaved($document);
			return null;
		} catch (InvalidArgumentException | InvalidField | DomainException $error) {
			return $error->getMessage();
		}
	}
}
