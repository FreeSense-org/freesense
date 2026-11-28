<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Networking;

use FreeSense\Validation\InvalidField;

/**
 * A DHCPv6 unique identifier in the 1.2 storage form: hexadecimal octets separated by colons, led by the two-octet
 * length of the identifier (little-endian) that dhcp6c writes to its DUID file, then the two-octet DUID type.
 * Types 1 (link-layer plus time), 3 (link-layer) and 4 (UUID) have fixed lengths; type 2 (enterprise number) and any other
 * type up to 130 octets are accepted. Type 0 is never valid.
 */
final readonly class Dhcp6Duid {
	public const int MAX_PAYLOAD_OCTETS = 130;
	/** Hardware type Ethernet, used by the link-layer types. */
	private const string ETHERNET = '00:01';

	private function __construct(public string $value) {}

	/** Accept a stored or pasted DUID, with or without the length prefix, and return its normal form. */
	public static function parse(string $text, string $field = 'global-v6duid'): self {
		$octets = self::octets($text, $field);
		if ($octets !== [] && hexdec($octets[0]) + 256 * hexdec($octets[1] ?? '00') !== count($octets) - 2) {
			$count = count($octets);
			array_unshift($octets, sprintf('%02x', $count & 0xff), sprintf('%02x', ($count >> 8) & 0xff));
		}
		$normal = implode(':', $octets);
		self::validate($octets, $field);
		return new self($normal);
	}

	/** Compose a DUID from the fields of one DUID type. A blank set of fields means "no DUID" and returns null. */
	public static function fromParts(int $type, array $parts): ?self {
		$field = static fn(string $name): string => trim((string)($parts[$name] ?? ''));
		switch ($type) {
			case 0:
				return $field('global-v6duid') === '' ? null : self::parse($field('global-v6duid'));
			case 1:
				if ($field('ipv6duidllt_time') === '' && $field('ipv6duidllt_ll') === '') {
					return null;
				}
				$time = self::unsigned($field('ipv6duidllt_time'), 0, 4294967295, 'ipv6duidllt_time', 'Enter the time in seconds since 2000-01-01 (0 to 4294967295).');
				$mac = self::mac($field('ipv6duidllt_ll'), 'ipv6duidllt_ll');
				return self::compose(1, self::ETHERNET . ':' . self::word($time) . ':' . $mac, 'ipv6duidllt_ll');
			case 2:
				if ($field('ipv6duiden_en') === '' && $field('ipv6duiden_id') === '') {
					return null;
				}
				$enterprise = self::unsigned($field('ipv6duiden_en'), 1, 4294967295, 'ipv6duiden_en', 'Enter an IANA enterprise number (1 to 4294967295).');
				$identifier = implode(':', self::octets($field('ipv6duiden_id'), 'ipv6duiden_id'));
				if ($identifier === '') {
					throw new InvalidField('ipv6duiden_id', 'Enter the identifier as hexadecimal octets such as 0a:1b:2c.');
				}
				return self::compose(2, self::word($enterprise) . ':' . $identifier, 'ipv6duiden_id');
			case 3:
				if ($field('ipv6duidll') === '') {
					return null;
				}
				return self::compose(3, self::ETHERNET . ':' . self::mac($field('ipv6duidll'), 'ipv6duidll'), 'ipv6duidll');
			case 4:
				if ($field('ipv6duiduuid') === '') {
					return null;
				}
				$bare = str_replace('-', '', strtolower($field('ipv6duiduuid')));
				if (preg_match('/\A[0-9a-f]{32}\z/D', $bare) !== 1) {
					throw new InvalidField('ipv6duiduuid', 'Enter a UUID such as 00000000-0000-0000-0000-000000000000.');
				}
				return self::compose(4, implode(':', str_split($bare, 2)), 'ipv6duiduuid');
		}
		throw new InvalidField('ipv6duidtype', 'Select a listed DUID type.');
	}

	/** True when the text is a valid DUID in either form. */
	public static function isValid(string $text): bool {
		try {
			self::parse($text);
			return true;
		} catch (InvalidField) {
			return false;
		}
	}

	public function type(): int {
		return (int)hexdec(substr($this->value, 6, 2) . substr($this->value, 9, 2));
	}

	/**
	 * The input values the editor shows for this DUID: the type and the fields of that type (raw for any other).
	 * @return array<string,string>
	 */
	public function parts(): array {
		$octets = explode(':', $this->value);
		$type = $this->type();
		$words = static fn(int $from): int => (int)hexdec(implode('', array_slice($octets, $from, 4)));
		return match (true) {
			$type === 1 && count($octets) === 16 => ['ipv6duidtype' => '1', 'ipv6duidllt_time' => (string)$words(6), 'ipv6duidllt_ll' => implode(':', array_slice($octets, 10))],
			$type === 2 && count($octets) >= 9 => ['ipv6duidtype' => '2', 'ipv6duiden_en' => (string)$words(4), 'ipv6duiden_id' => implode(':', array_slice($octets, 8))],
			$type === 3 && count($octets) === 12 => ['ipv6duidtype' => '3', 'ipv6duidll' => implode(':', array_slice($octets, 6))],
			$type === 4 && count($octets) === 20 => ['ipv6duidtype' => '4', 'ipv6duiduuid' => self::uuid(array_slice($octets, 4))],
			default => ['ipv6duidtype' => '0'],
		};
	}

	/** @param list<string> $octets */
	private static function uuid(array $octets): string {
		$hex = implode('', $octets);
		return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
	}

	private static function compose(int $type, string $body, string $field): self {
		return self::parse(sprintf('00:%02x:', $type) . $body, $field);
	}

	/** @return list<string> two-digit lowercase octets */
	private static function octets(string $text, string $field): array {
		$text = strtolower(trim($text));
		if ($text === '') {
			return [];
		}
		$octets = [];
		foreach (explode(':', str_replace('-', ':', $text)) as $octet) {
			if (preg_match('/\A[0-9a-f]{1,2}\z/D', $octet) !== 1) {
				throw new InvalidField($field, 'A valid DUID has hexadecimal octets separated by colons, such as 00:01:00:01:2a:...');
			}
			$octets[] = str_pad($octet, 2, '0', STR_PAD_LEFT);
		}
		return $octets;
	}

	/** @param list<string> $octets */
	private static function validate(array $octets, string $field): void {
		$count = count($octets);
		$type = $count >= 4 ? (int)hexdec($octets[2] . $octets[3]) : 0;
		$length = match ($type) {
			0 => null, 1 => 16, 3 => 12, 4 => 20, default => $count >= 5 && $count <= self::MAX_PAYLOAD_OCTETS + 2 ? $count : null,
		};
		if ($length === null || $count !== $length) {
			throw new InvalidField($field, 'A valid DUID must be specified: type 1 has 14 octets, type 3 has 10, type 4 has 18, and no DUID is longer than 130 octets.');
		}
	}

	private static function unsigned(string $text, int $min, int $max, string $field, string $message): int {
		if (preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/D', $text) !== 1 || (int)$text < $min || (int)$text > $max) {
			throw new InvalidField($field, $message);
		}
		return (int)$text;
	}

	private static function mac(string $text, string $field): string {
		if (preg_match('/\A[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}\z/D', trim($text)) !== 1) {
			throw new InvalidField($field, 'Enter a link-layer address such as 00:11:22:33:44:55.');
		}
		return implode(':', self::octets($text, $field));
	}

	private static function word(int $number): string {
		return implode(':', str_split(str_pad(dechex($number), 8, '0', STR_PAD_LEFT), 2));
	}
}
