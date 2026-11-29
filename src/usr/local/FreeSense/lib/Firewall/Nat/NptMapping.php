<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * One network prefix translation (NPt, RFC 6296): the internal IPv6 prefix is exchanged for an external one of the same size.
 * The external prefix is literal or `track:<role>`, the prefix currently delegated to a tracking interface.
 */
final readonly class NptMapping {
	private const array FIELDS = ['id', 'enabled', 'interface', 'internal', 'external', 'description', 'no_sync'];

	private function __construct(public array $fields) {}

	public static function fromFields(array $fields): self {
		if (array_diff(array_keys($fields), self::FIELDS)) {
			throw new InvalidField('mappings', 'An NPt mapping contains an unknown setting.');
		}
		$id = $fields['id'] ?? null;
		if (!is_string($id) || !TextFormat::Identifier128->accepts($id)) throw new InvalidField('id', 'Choose a valid mapping ID.');
		if (!is_bool($fields['enabled'] ?? null)) throw new InvalidField('enabled', 'Choose whether the mapping is enabled.');
		$result = ['id' => $id, 'enabled' => $fields['enabled']];
		$interface = $fields['interface'] ?? 'wan';
		if (!is_string($interface) || ($interface !== '' && !InterfaceBinding::validRole($interface))) {
			throw new InvalidField('interface', 'Select an assigned interface.');
		}
		if ($interface !== '' && $interface !== 'wan') $result['interface'] = $interface;
		$internal = self::prefix($fields['internal'] ?? null, 'internal');
		$result['internal'] = $internal->selector() . ($internal->prefix === 128 ? '/128' : '');
		$external = $fields['external'] ?? null;
		if (is_string($external) && preg_match('/\Atrack:(lan|opt[1-9][0-9]{0,28})\z/', $external) === 1) {
			$result['external'] = $external;
		} else {
			$outside = self::prefix($external, 'external');
			if ($outside->prefix !== $internal->prefix) {
				throw new InvalidField('external', 'The specified source prefix size must be equal to the destination prefix size.');
			}
			if ($outside->overlaps($internal)) throw new InvalidField('external', 'The internal and external prefixes must be distinct.');
			$result['external'] = $outside->selector() . ($outside->prefix === 128 ? '/128' : '');
		}
		if (array_key_exists('description', $fields)) {
			if (!PortForward::validDescription($fields['description'])) throw new InvalidField('description', 'Use one line of up to 255 bytes.');
			$result['description'] = $fields['description'];
		}
		if (array_key_exists('no_sync', $fields)) {
			if (!is_bool($fields['no_sync'])) throw new InvalidField('no_sync', 'Select whether this option applies.');
			if ($fields['no_sync']) $result['no_sync'] = true;
		}
		return new self($result);
	}

	public static function prefix(mixed $value, string $field): IpLiteral {
		$ip = is_string($value) ? IpLiteral::parse($value) : null;
		if ($ip === null || $ip->version() !== 6 || $ip->prefix === null || $ip->prefix < 1 || !$ip->isNetwork() || !$ip->isRoutedIpv6()) {
			throw new InvalidField($field, 'Enter a global or unique local IPv6 prefix with its length, such as fd00:1::/64.');
		}
		return $ip;
	}

	/** The role of a delegated external prefix. */
	public function tracks(): ?string {
		return str_starts_with($this->fields['external'], 'track:') ? substr($this->fields['external'], 6) : null;
	}
}
