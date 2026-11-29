<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use FreeSense\Dhcp\KeaHighAvailability;
use FreeSense\Validation\InvalidField;

/**
 * The pinned General Settings of how the resolver is reached: Listen Port, the SSL/TLS service for clients with its certificate
 * and port, and the System Domain Local Zone Type. Values are the `unbound` elements port, enablessl, sslcertref, tlsport and
 * system_domain_local_zone_type; an empty value means the pinned default.
 */
final readonly class ResolverListener {
	public const array ELEMENTS = ['port', 'enablessl', 'sslcertref', 'tlsport', 'system_domain_local_zone_type'];
	public const array ZONE_TYPES = ['deny' => 'Deny', 'refuse' => 'Refuse', 'static' => 'Static', 'transparent' => 'Transparent',
		'typetransparent' => 'Type Transparent', 'redirect' => 'Redirect', 'inform' => 'Inform', 'inform_deny' => 'Inform Deny',
		'nodefault' => 'No Default'];

	public function __construct(public int $port = 53, public bool $tls = false, public string $certificate = '', public int $tlsPort = 853,
		public string $zoneType = 'transparent') {}

	/** @param array<string,string> $values element => text of the saved section */
	public static function fromElements(array $values): self {
		$port = static function (string $element, string $field, int $default) use ($values): int {
			$text = $values[$element] ?? '';
			if ($text === '') {
				return $default;
			}
			if (preg_match('/\A[1-9][0-9]{0,4}\z/', $text) !== 1 || (int)$text > 65535) {
				throw new InvalidField($field, 'Enter a port from 1 to 65535, or leave it blank.');
			}
			return (int)$text;
		};
		$tls = isset($values['enablessl']);
		$certificate = $values['sslcertref'] ?? '';
		$listener = new self($port('port', 'port', 53), $tls, $certificate, $port('tlsport', 'tlsPort', 853),
			($values['system_domain_local_zone_type'] ?? '') === '' ? 'transparent' : $values['system_domain_local_zone_type']);
		if (!isset(self::ZONE_TYPES[$listener->zoneType])) {
			throw new InvalidField('zoneType', 'Choose a local zone type.');
		}
		if ($tls && preg_match('/\A[A-Za-z0-9]{1,64}\z/', $certificate) !== 1) {
			throw new InvalidField('certificate', 'The SSL/TLS service needs a server certificate.');
		}
		if ($tls && $listener->port === $listener->tlsPort) {
			throw new InvalidField('tlsPort', 'The SSL/TLS port must differ from the listen port.');
		}
		return $listener;
	}

	/** The command values. */
	public function values(): array {
		return ['port' => $this->port === 53 ? '' : (string)$this->port, 'tls' => $this->tls, 'certificate' => $this->certificate,
			'tlsPort' => $this->tlsPort === 853 ? '' : (string)$this->tlsPort, 'zoneType' => $this->zoneType];
	}

	/**
	 * The files of the SSL/TLS service: the certificate with its chain, and its key.
	 * @return array{string,string}
	 */
	public function material(DOMDocument $doc): array {
		$material = KeaHighAvailability::certificate($doc, $this->certificate, 'certificate');
		return [rtrim($material['crt']) . "\n" . $material['ca'], $material['prv']];
	}
}
