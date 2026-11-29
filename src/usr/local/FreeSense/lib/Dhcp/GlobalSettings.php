<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Validation\InvalidField;

/**
 * The server-wide DHCPv4 record (/freesense/kea) of Services > DHCP Server > Settings: the default DNS registration policy, the
 * log level, High Availability and the custom Kea configuration. Early DNS Registration (kea/earlydnsreg) has its own owner
 * (Dns\DhcpRegistration); it is read here so the page shows and revisions it with the rest.
 */
final readonly class GlobalSettings {
	private function __construct(private ?string $logLevel, private array $custom, public ?array $haHook, public array $haFiles) {}

	public static function directory(): string {
		return getenv('FREESENSE_DHCP4_DIR') ?: '/var/db/freesense-dhcp4';
	}

	public static function fromDocument(DOMDocument $doc): self {
		$values = self::read($doc);
		[$hook, $files] = KeaHighAvailability::hook($doc, self::directory(), 'kea');
		return new self(self::record($doc) === null || Dhcp6Fields::scalar(self::record($doc), 'loglevel') === null ? null : $values['logLevel'],
			KeaCustomConfig::decode($values['customKeaConfig'], 'customKeaConfig'), $hook, $files);
	}

	/** Add the server-wide settings to the generated `Dhcp4` object. */
	public function apply(array $config): array {
		if ($this->logLevel !== null) {
			$config['loggers'] = [['name' => 'kea-dhcp4', 'output-options' => [['output' => 'syslog']], 'severity' => $this->logLevel]];
		}
		if ($this->haHook !== null) {
			$config['hooks-libraries'][] = $this->haHook;
		}
		return KeaCustomConfig::merge($config, $this->custom);
	}

	private static function record(DOMDocument $doc): ?DOMElement {
		$node = (new DOMXPath($doc))->query('/freesense/kea')->item(0);
		return $node instanceof DOMElement ? $node : null;
	}

	public static function read(DOMDocument $doc): array {
		$record = self::record($doc);
		$text = static fn(string $name): ?string => $record === null ? null : Dhcp6Fields::scalar($record, $name);
		$level = $text('loglevel');
		$values = ['dnsRegistration' => $text('dnsreg') !== null,
			'earlyDnsRegistration' => $text('earlydnsreg') !== null,
			'logLevel' => in_array($level, Dhcp6GlobalSettings::LOG_LEVELS, true) ? $level : 'WARN',
			'customKeaConfig' => Dhcp6Fields::decodeCustom($text('custom_kea_config'))];
		foreach (KeaHighAvailability::read($doc, 'kea') as $name => $value) {
			$values['ha_' . $name] = $value;
		}
		return $values + ['revision' => hash('sha256', json_encode($values, JSON_THROW_ON_ERROR))];
	}

	public static function replace(DOMDocument $doc, array $values, bool $mayCustom): array {
		$current = self::read($doc);
		if (!hash_equals($current['revision'], $values['revision'])) {
			throw new DomainException('The DHCP server settings changed. Refresh before saving.');
		}
		if (!in_array($values['logLevel'], Dhcp6GlobalSettings::LOG_LEVELS, true)) {
			throw new InvalidField('logLevel', 'Choose a log level.');
		}
		$custom = $values['customKeaConfig'] ?? $current['customKeaConfig'];
		KeaCustomConfig::decode($custom, 'customKeaConfig');
		if (!$mayCustom && ScopeOptions::changesCustom($current, ['customKeaConfig' => $custom])) {
			throw new InvalidField('customKeaConfig', 'Changing the custom Kea configuration requires the DHCP custom configuration privilege.');
		}
		$ha = null;
		if (array_key_exists('ha_enable', $values)) {
			$fields = [];
			foreach ([...KeaHighAvailability::FLAGS, ...KeaHighAvailability::TEXT] as $name) {
				$fields[$name] = $values['ha_' . $name] ?? (in_array($name, KeaHighAvailability::FLAGS, true) ? false : '');
			}
			try {
				$ha = KeaHighAvailability::validate($doc, $fields);
			} catch (InvalidField $error) {
				throw new InvalidField('ha_' . $error->field, $error->getMessage());
			}
		}
		$record = self::record($doc) ?? $doc->documentElement->appendChild($doc->createElement('kea'));
		$edit = new XmlEdit($record);
		$edit->flag('dnsreg', $values['dnsRegistration']);
		$edit->text('loglevel', $values['logLevel'] === 'WARN' && $edit->children('loglevel') === [] ? null : $values['logLevel']);
		$edit->text('custom_kea_config', $custom === '' ? null : base64_encode($custom));
		if ($ha !== null && ($ha['enable'] || (new DOMXPath($doc))->query('/freesense/kea/ha')->length > 0)) {
			KeaHighAvailability::write($doc, $ha, 'kea');
		}
		self::fromDocument($doc);
		return self::read($doc);
	}
}
