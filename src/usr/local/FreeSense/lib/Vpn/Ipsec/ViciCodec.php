<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use InvalidArgumentException;

/**
 * strongSwan VICI wire format (src/libcharon/plugins/vici/README.md): a packet is a 32-bit big-endian length, one type
 * byte, for named types an 8-bit name, then the message. A message is a sequence of elements: SECTION_START (1, name),
 * SECTION_END (2), KEY_VALUE (3, name, 16-bit value), LIST_START (4, name), LIST_ITEM (5, 16-bit value), LIST_END (6).
 * Decoded messages are nested arrays: sections become arrays, lists become lists of strings.
 */
final class ViciCodec {
	public const int CMD_REQUEST = 0;
	public const int CMD_RESPONSE = 1;
	public const int CMD_UNKNOWN = 2;
	public const int EVENT_REGISTER = 3;
	public const int EVENT_UNREGISTER = 4;
	public const int EVENT_CONFIRM = 5;
	public const int EVENT_UNKNOWN = 6;
	public const int EVENT = 7;

	/** Bounded packet size; status replies of a busy gateway stay far below it. */
	public const int MAX_PACKET = 4194304;
	private const int MAX_DEPTH = 16;

	public static function packet(int $type, string $name = '', array $message = []): string {
		$body = chr($type);
		if (in_array($type, [self::CMD_REQUEST, self::EVENT_REGISTER, self::EVENT_UNREGISTER, self::EVENT], true)) {
			$body .= self::name($name);
		}
		$body .= self::encode($message);
		return pack('N', strlen($body)) . $body;
	}

	/** @param array<int|string,mixed> $message */
	public static function encode(array $message, int $depth = 0): string {
		if ($depth > self::MAX_DEPTH) {
			throw new InvalidArgumentException('VICI message nesting is too deep.');
		}
		$out = '';
		foreach ($message as $key => $value) {
			$key = (string)$key;
			if (is_array($value) && array_is_list($value) && $value !== [] && !is_array($value[0])) {
				$out .= chr(4) . self::name($key);
				foreach ($value as $item) {
					$out .= chr(5) . self::value((string)$item);
				}
				$out .= chr(6);
			} elseif (is_array($value)) {
				$out .= chr(1) . self::name($key) . self::encode($value, $depth + 1) . chr(2);
			} else {
				$out .= chr(3) . self::name($key) . self::value(is_bool($value) ? ($value ? 'yes' : 'no') : (string)$value);
			}
		}
		return $out;
	}

	/** @return array{type:int,name:string,message:array<string,mixed>} */
	public static function decodePacket(string $body): array {
		if ($body === '') {
			throw new InvalidArgumentException('Empty VICI packet.');
		}
		$type = ord($body[0]);
		$offset = 1;
		$name = '';
		if (in_array($type, [self::CMD_REQUEST, self::EVENT_REGISTER, self::EVENT_UNREGISTER, self::EVENT], true)) {
			$name = self::readName($body, $offset);
		}
		return ['type' => $type, 'name' => $name, 'message' => self::decode($body, $offset)];
	}

	/** @return array<string,mixed> */
	public static function decode(string $data, int &$offset = 0, int $depth = 0): array {
		$out = [];
		$length = strlen($data);
		while ($offset < $length) {
			$element = ord($data[$offset++]);
			switch ($element) {
				case 1:
					if ($depth >= self::MAX_DEPTH) {
						throw new InvalidArgumentException('VICI message nesting is too deep.');
					}
					$key = self::readName($data, $offset);
					$out[$key] = self::decode($data, $offset, $depth + 1);
					break;
				case 2:
					if ($depth === 0) {
						throw new InvalidArgumentException('Unbalanced VICI section end.');
					}
					return $out;
				case 3:
					$key = self::readName($data, $offset);
					$out[$key] = self::readValue($data, $offset);
					break;
				case 4:
					$key = self::readName($data, $offset);
					$list = [];
					while (true) {
						if ($offset >= $length) {
							throw new InvalidArgumentException('Truncated VICI list.');
						}
						$item = ord($data[$offset++]);
						if ($item === 6) {
							break;
						}
						if ($item !== 5) {
							throw new InvalidArgumentException('Invalid VICI list element.');
						}
						$list[] = self::readValue($data, $offset);
					}
					$out[$key] = $list;
					break;
				default:
					throw new InvalidArgumentException('Invalid VICI element.');
			}
		}
		if ($depth !== 0) {
			throw new InvalidArgumentException('Truncated VICI section.');
		}
		return $out;
	}

	private static function name(string $name): string {
		if (strlen($name) > 255) {
			throw new InvalidArgumentException('VICI name too long.');
		}
		return chr(strlen($name)) . $name;
	}

	private static function value(string $value): string {
		if (strlen($value) > 65535) {
			throw new InvalidArgumentException('VICI value too long.');
		}
		return pack('n', strlen($value)) . $value;
	}

	private static function readName(string $data, int &$offset): string {
		if ($offset >= strlen($data)) {
			throw new InvalidArgumentException('Truncated VICI name.');
		}
		$len = ord($data[$offset++]);
		if ($offset + $len > strlen($data)) {
			throw new InvalidArgumentException('Truncated VICI name.');
		}
		$name = substr($data, $offset, $len);
		$offset += $len;
		return $name;
	}

	private static function readValue(string $data, int &$offset): string {
		if ($offset + 2 > strlen($data)) {
			throw new InvalidArgumentException('Truncated VICI value.');
		}
		$len = unpack('n', substr($data, $offset, 2))[1];
		$offset += 2;
		if ($offset + $len > strlen($data)) {
			throw new InvalidArgumentException('Truncated VICI value.');
		}
		$value = substr($data, $offset, $len);
		$offset += $len;
		return $value;
	}
}
