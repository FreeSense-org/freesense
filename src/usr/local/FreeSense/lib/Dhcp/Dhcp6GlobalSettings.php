<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Validation\InvalidField;

/** The pinned Services > DHCPv6 Server > Settings record (/freesense/kea6). High availability (kea6/ha) is kept as saved. */
final class Dhcp6GlobalSettings {
	public const array LOG_LEVELS = ['FATAL', 'ERROR', 'WARN', 'INFO', 'DEBUG'];

	private static function record(DOMDocument $doc): ?DOMElement {
		$node = (new DOMXPath($doc))->query('/freesense/kea6')->item(0);
		return $node instanceof DOMElement ? $node : null;
	}

	public static function read(DOMDocument $doc): array {
		$record = self::record($doc);
		$text = static fn(string $name): ?string => $record === null ? null : Dhcp6Fields::scalar($record, $name);
		$level = $text('loglevel');
		$values = ['dnsRegistration' => $text('dnsreg') !== null, 'earlyDnsRegistration' => $text('earlydnsreg') !== null,
			'logLevel' => in_array($level, self::LOG_LEVELS, true) ? $level : 'WARN',
			'customKeaConfig' => Dhcp6Fields::decodeCustom($text('custom_kea_config')),
			'highAvailability' => $record !== null && (new DOMXPath($doc))->query('ha/enable', $record)->length > 0];
		// The pinned High Availability fields as the 1.2 page names them (ha_enable, ha_role, ...).
		foreach (Dhcp6HighAvailability::read($doc) as $name => $value) {
			$values['ha_' . $name] = $value;
		}
		return $values + ['relayEnabled' => ServerRelayExclusion::relayEnabled($doc, 6),
			'revision' => hash('sha256', $record === null ? '' : $doc->saveXML($record))];
	}

	public static function replace(DOMDocument $doc, array $values): array {
		if (!hash_equals(self::read($doc)['revision'], $values['revision'])) {
			throw new DomainException('The DHCPv6 settings changed. Refresh before saving.');
		}
		if (!in_array($values['logLevel'], self::LOG_LEVELS, true)) {
			throw new InvalidField('logLevel', 'Choose a log level.');
		}
		KeaCustomConfig::decode($values['customKeaConfig'], 'customKeaConfig');
		$ha = null;
		if (array_key_exists('ha_enable', $values)) {
			$fields = [];
			foreach ([...Dhcp6HighAvailability::FLAGS, ...Dhcp6HighAvailability::TEXT] as $name) {
				$fields[$name] = $values['ha_' . $name] ?? (in_array($name, Dhcp6HighAvailability::FLAGS, true) ? false : '');
			}
			try {
				$ha = Dhcp6HighAvailability::validate($doc, $fields);
			} catch (\FreeSense\Validation\InvalidField $error) {
				throw new \FreeSense\Validation\InvalidField('ha_' . $error->field, $error->getMessage());
			}
		}
		$record = self::record($doc) ?? $doc->documentElement->appendChild($doc->createElement('kea6'));
		$edit = new XmlEdit($record);
		$edit->flag('dnsreg', $values['dnsRegistration']);
		$edit->flag('earlydnsreg', $values['earlyDnsRegistration']);
		$edit->text('loglevel', $values['logLevel']);
		$edit->text('custom_kea_config', $values['customKeaConfig'] === '' && $edit->children('custom_kea_config') === [] ? null : base64_encode($values['customKeaConfig']));
		if ($ha !== null) {
			Dhcp6HighAvailability::write($doc, $ha);
		}
		return self::read($doc);
	}

	public static function logLevel(DOMDocument $doc): string {
		return self::read($doc)['logLevel'];
	}
}
