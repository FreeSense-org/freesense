<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Snmp;

use DomainException;
use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * The one writer of the `snmpd` section (pinned snmp_save()). The community strings are never sent back to the browser: an
 * empty field keeps the stored one.
 */
final class SnmpSettingsEditor {
	public static function revision(DOMDocument $document): string {
		return hash('sha256', (string)(new DOMXPath($document))->query('/*/snmpd')?->item(0)?->C14N());
	}

	/** @return array<string,string> value => label of the Bind Interfaces field */
	public static function bindChoices(DOMDocument $document): array {
		$choices = ['all' => 'All'];
		try {
			foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) {
				$choices[$role] = $binding->field('descr') ?: strtoupper($role);
			}
			foreach (VirtualIps::choices($document) as $id => $row) {
				$choices['_vip' . $id] = $row['address'] . ' (' . strtoupper($row['role']) . ' virtual IP)';
			}
		} catch (InvalidArgumentException | DomainException) {
			// Interfaces or virtual IPs that need repair are not offered.
		}
		return $choices + ['lo0' => 'Localhost'];
	}

	/** @param array<string,mixed> $f */
	public static function save(DOMDocument $document, string $revision, array $f): void {
		if (!hash_equals(self::revision($document), $revision)) throw new DomainException('The SNMP settings changed. Refresh before saving.');
		if ($document->documentElement === null) throw new DomainException('The configuration is empty.');
		$current = SnmpSettings::fromDocument($document);
		$values = [];
		foreach (['syslocation' => 'system location', 'syscontact' => 'system contact', 'rocommunity' => 'read community string',
			'trapstring' => 'SNMP trap string', 'trapserver' => 'trap server'] as $field => $name) {
			$value = (string)$f[$field];
			if ($value === '' && in_array($field, ['rocommunity', 'trapstring'], true)) $value = $current->texts[$field];
			if (!SnmpSettings::safeText($value)) {
				throw new InvalidField($field, "Invalid character (#, quote, backslash, \$( or line break) in the $name, or it is longer than 255 bytes.");
			}
			$values[$field] = $value;
		}
		$ports = ['pollport' => trim((string)$f['pollport']), 'trapserverport' => trim((string)$f['trapserverport'])];
		foreach ($ports as $field => $port) {
			if ($port !== '' && !SnmpSettings::validPort($port)) {
				throw new InvalidField($field, $field === 'pollport' ? 'The polling port must be a valid port number.'
					: 'The trap server port must be a valid port number.');
			}
		}
		if ($f['enable']) {
			if ($values['rocommunity'] === '') throw new InvalidField('rocommunity', 'The field Community is required.');
			if ($ports['pollport'] === '') throw new InvalidField('pollport', 'The field Polling Port is required.');
		}
		$server = trim($values['trapserver']);
		if ($f['trapenable']) {
			if ($server === '') throw new InvalidField('trapserver', 'The field Trap server is required.');
			if ($ports['trapserverport'] === '') throw new InvalidField('trapserverport', 'The field Trap server port is required.');
			if ($values['trapstring'] === '') throw new InvalidField('trapstring', 'The field Trap string is required.');
		}
		if ($server !== '' && !TextFormat::NetworkHost->accepts($server)) {
			throw new InvalidField('trapserver', 'The trap server must be an IP address or a host name.');
		}
		$choices = self::bindChoices($document);
		$bind = array_values($f['bindip']);
		foreach ($bind as $entry) {
			if (!isset($choices[$entry])) throw new InvalidField('bindip', "$entry is not an interface SNMP can bind to.");
		}
		if ($bind === []) throw new InvalidField('bindip', 'Select the interfaces SNMP listens on, or All.');

		$section = ConfigSection::create($document, 'snmpd');
		$section->setFlag('enable', (bool)$f['enable']);
		foreach (['pollport' => $ports['pollport'], 'syslocation' => $values['syslocation'], 'syscontact' => $values['syscontact'],
			'rocommunity' => $values['rocommunity']] as $name => $value) $section->set($name, $value);
		$section->setFlag('trapenable', (bool)$f['trapenable']);
		foreach (['trapserver' => $server, 'trapserverport' => $ports['trapserverport'], 'trapstring' => $values['trapstring']] as $name => $value) {
			$section->set($name, $value);
		}
		$modules = ConfigSection::create($document, 'snmpd', 'modules');
		foreach (array_keys(SnmpSettings::MODULES) as $module) {
			// Host Resources needs MibII (pinned page rule).
			$modules->setFlag($module, (bool)$f[$module] || ($module === 'mibii' && $f['hostres']));
		}
		$modules->setFlag('bridge', $current->modules['bridge']);
		$section->set('ipprotocol', (string)$f['ipprotocol']);
		$section->set('bindip', implode(',', $bind));
	}
}
