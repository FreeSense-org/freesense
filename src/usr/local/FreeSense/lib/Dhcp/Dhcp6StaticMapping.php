<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMElement;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** One pinned dhcpdv6 <staticmap>: a DUID with an optional address, delegated prefix and host name. */
final readonly class Dhcp6StaticMapping {
	public const int MAX_ROWS = 256;
	public const array FIELDS = [
		'duid' => ['format' => 'printableLine', 'maxBytes' => 390, 'label' => 'DHCP Unique Identifier'],
		'address' => ['format' => 'ipv6', 'maxBytes' => 45, 'label' => 'IPv6 Address'],
		'pdPrefix' => ['format' => 'ipv6Cidr', 'maxBytes' => 49, 'label' => 'Delegated Prefix'],
		'hostname' => ['format' => 'dnsLabel', 'maxBytes' => 63, 'label' => 'Hostname'],
		'description' => ['format' => 'printableLine', 'maxBytes' => 255, 'label' => 'Description'],
	];

	private function __construct(public string $duid, public string $address, public string $pdPrefix, public string $hostname,
		public string $description, public string $earlyDnsRegistration, public string $customKeaConfig) {}

	/** Pinned DUID text: hex bytes separated by colons (a dash is accepted as in the pinned page), 2 to 130 bytes. */
	public static function duid(string $value): ?string {
		$value = strtolower(str_replace('-', ':', trim($value)));
		if (!preg_match('/\A[0-9a-f]{2}(?::[0-9a-f]{2}){1,129}\z/', $value)) {
			return null;
		}
		return $value;
	}

	public static function fromFields(array $fields): self {
		$values = [];
		foreach (self::FIELDS as $name => $spec) {
			$value = $fields[$name] ?? '';
			if (!is_string($value) || strlen($value) > $spec['maxBytes'] || ($value !== '' && !TextFormat::from($spec['format'])->accepts($value))) {
				throw new InvalidField($name, 'Enter a valid ' . $spec['label'] . '.');
			}
			$values[$name] = $value;
		}
		$duid = self::duid($values['duid']) ?? throw new InvalidField('duid', 'A valid DUID must be specified.');
		if ($values['pdPrefix'] !== '') {
			$prefix = IpLiteral::parse($values['pdPrefix']);
			if ($prefix?->version() !== 6 || $prefix->prefix === null || !$prefix->isNetwork()) {
				throw new InvalidField('pdPrefix', 'A valid delegated prefix must be specified.');
			}
			$values['pdPrefix'] = $prefix->selector();
		}
		$policy = $fields['earlyDnsRegistration'] ?? 'default';
		if (!is_string($policy) || !in_array($policy, Dhcp6Fields::POLICIES, true)) {
			throw new InvalidField('earlyDnsRegistration', 'Choose an early DNS registration policy.');
		}
		$custom = $fields['customKeaConfig'] ?? '';
		if (!is_string($custom)) {
			throw new InvalidField('customKeaConfig', 'Custom configuration is not a well formed JSON object.');
		}
		KeaCustomConfig::decode($custom, 'customKeaConfig');
		return new self($duid, $values['address'] === '' ? '' : inet_ntop(inet_pton($values['address'])), $values['pdPrefix'],
			strtolower($values['hostname']), $values['description'], $policy, $custom);
	}

	/** Read a stored mapping leniently: the pinned page stored the fields as typed. */
	public static function fromXml(DOMElement $node): self {
		$text = static fn(string $name): string => Dhcp6Fields::scalar($node, $name) ?? '';
		return new self(strtolower(str_replace('-', ':', $text('duid'))), $text('ipaddrv6'), $text('pdprefix'), $text('hostname'), $text('descr'),
			in_array($text('earlydnsregpolicy'), Dhcp6Fields::POLICIES, true) ? $text('earlydnsregpolicy') : 'default',
			Dhcp6Fields::decodeCustom(Dhcp6Fields::scalar($node, 'custom_kea_config')));
	}

	/** Write in place: ISC-only filename/rootpath and unknown children stay. */
	public function write(DOMElement $node): void {
		$edit = new XmlEdit($node);
		$edit->text('duid', $this->duid);
		$edit->text('ipaddrv6', $this->address);
		$edit->text('hostname', $this->hostname);
		$edit->text('descr', $this->description);
		$edit->text('earlydnsregpolicy', $this->earlyDnsRegistration);
		$edit->text('pdprefix', $this->pdPrefix === '' ? null : $this->pdPrefix);
		$edit->text('custom_kea_config', base64_encode($this->customKeaConfig));
	}

	public function fields(): array {
		return ['duid' => $this->duid, 'address' => $this->address, 'pdPrefix' => $this->pdPrefix, 'hostname' => $this->hostname,
			'description' => $this->description, 'earlyDnsRegistration' => $this->earlyDnsRegistration, 'customKeaConfig' => $this->customKeaConfig];
	}
}
