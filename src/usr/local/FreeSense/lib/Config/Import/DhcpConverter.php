<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\LanSettings;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use DomainException;

/**
 * The 2.0 DHCPv4 server reads one LAN scope with a fixed set of elements and refuses the whole section otherwise. Convert
 * that set and the static mappings (which 2.0 names differently); list every other configured setting and scope.
 */
final class DhcpConverter implements SectionConverter {
	/** Settings that decide who gets an address or may use the LAN. */
	private const array RESTRICTIONS = ['denyunknown', 'staticarp', 'mac_allow', 'mac_deny'];
	private const array MAPPING = ['mac' => 'mac', 'cid' => 'clientId', 'ipaddr' => 'address', 'hostname' => 'hostname', 'descr' => 'description'];

	public function sections(): array {
		return ['dhcpd'];
	}

	public function convert(ImportContext $context): void {
		$section = $context->section('dhcpd');
		foreach ($section === null ? [] : ImportContext::children($section) as $scope) {
			if ($scope->tagName !== 'lan' && ImportContext::has($scope, 'enable')) {
				$context->unsupported('DHCP server on ' . $context->interfaceName($scope->tagName) . ': 2.0 serves DHCP on the LAN only.');
			} elseif ($scope->tagName !== 'lan' && ImportContext::populated($scope)) {
				$context->note('Settings of disabled DHCP servers outside the LAN are not carried over.');
			}
		}
		$lan = ImportContext::find($section, 'lan');
		if ($lan === null) {
			return;
		}
		$target = $context->element($context->targetSection('dhcpd'), 'lan');
		$enabled = ImportContext::has($lan, 'enable');
		$dns = 0;
		$mappings = [];
		foreach (ImportContext::children($lan) as $node) {
			$name = $node->tagName;
			$value = trim($node->textContent);
			if ($name === 'enable') {
				continue;
			}
			if ($name === 'staticmap') {
				$mappings[] = $node;
			} elseif ($name === 'range') {
				$range = $context->element($target, 'range');
				foreach (['from', 'to'] as $end) {
					$context->element($range, $end, ImportContext::text($node, $end));
				}
			} elseif (in_array($name, ['gateway', 'defaultleasetime', 'maxleasetime', 'registrationDomain', 'registrationPolicy', 'dnsregpolicy'], true)) {
				if ($value !== '') {
					$context->element($target, $name, $value);
				}
			} elseif ($name === 'dnsserver') {
				if ($value !== '' && $dns++ < 4) {
					$context->element($target, $name, $value);
				} elseif ($value !== '') {
					$context->unsupported('DHCP server on the LAN: only four DNS servers are handed out; ' . ImportContext::plain($value, 60) . ' is left out.');
				}
			} elseif ($name === 'denyunknown' && $value === 'disabled') {
				continue;
			} elseif (ImportContext::populated($node)) {
				$message = "DHCP server on the LAN: the setting \"$name\" is not applied.";
				$enabled && in_array($name, self::RESTRICTIONS, true) ? $context->lost(ImportContext::ACCESS, "$message In 1.2, switch it off.")
					: $context->unsupported($message);
			} elseif (in_array($name, ['denyunknown', 'ignorebootp', 'staticarp', 'ignoreclientuids', 'nonak', 'disablepingcheck'], true)) {
				// Both restrict who gets an address or talks on the LAN.
				$message = "DHCP server on the LAN: the option \"$name\" is not applied.";
				$enabled && in_array($name, ['denyunknown', 'staticarp'], true) ? $context->lost(ImportContext::ACCESS, "$message In 1.2, switch it off.")
					: $context->unsupported($message);
			}
		}
		if ($enabled) {
			$context->element($target, 'enable');
		}
		$error = $this->error($context);
		if ($error !== null) {
			$context->unsupported('DHCP server on the LAN cannot be applied and is left without settings: ' . rtrim($error, '.') . '.');
			$target->parentNode->remove();
			return;
		}
		foreach ($mappings as $index => $mapping) {
			$this->mapping($context, $target, $mapping, $index);
		}
	}

	private function mapping(ImportContext $context, DOMElement $target, DOMElement $mapping, int $index): void {
		$label = 'DHCP static mapping "' . (ImportContext::text($mapping, 'mac') ?: ImportContext::text($mapping, 'cid')) . '"';
		$node = $context->element($target, 'staticmap');
		$context->element($node, 'id', substr(hash('sha256', "freesense-import-1.2\0staticmap\0$index"), 0, 32));
		foreach (ImportContext::children($mapping) as $child) {
			if (isset(self::MAPPING[$child->tagName])) {
				$value = trim($child->textContent);
				if ($value !== '') {
					$context->element($node, self::MAPPING[$child->tagName], $child->tagName === 'descr' ? ImportContext::plain($value, 255) : $value);
				}
			} elseif (ImportContext::populated($child)) {
				$context->unsupported("$label: the setting \"{$child->tagName}\" is not applied.");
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
			LanSettings::fromDocument($document);
			ServerConfig::fromSaved($document);
			return null;
		} catch (InvalidArgumentException | InvalidField | DomainException $error) {
			return $error->getMessage();
		}
	}
}
