<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use InvalidArgumentException;

/** An explicit selection of one-byte ICMP types in the rule's address family. */
final readonly class IcmpTypes {
	private const int MAX = 255;

	private function __construct(public array $codes) {}

	public static function schema(): array {
		return ['type' => 'list', 'minItems' => 1, 'maxItems' => self::MAX + 1, 'unique' => true, 'required' => false,
			'items' => ['type' => 'integer', 'min' => 0, 'max' => self::MAX]];
	}

	public static function parse(mixed $value, bool $fromXml, int $number): self {
		if ($fromXml && is_string($value)) {
			if (strlen($value) > 1023 || preg_match('/\A(?:0|[1-9][0-9]{0,2})(?:,(?:0|[1-9][0-9]{0,2}))*\z/', $value) !== 1) {
				throw new InvalidArgumentException("Rule $number icmp_types contains invalid stored values.");
			}
			$value = array_map('intval', explode(',', $value));
		}
		if (!is_array($value) || !array_is_list($value) || $value === [] || count($value) > self::MAX + 1) {
			throw new InvalidArgumentException("Rule $number icmp_types must be a nonempty list of distinct ICMP types.");
		}
		$seen = [];
		foreach ($value as $code) {
			if (!is_int($code) || $code < 0 || $code > self::MAX || isset($seen[$code])) {
				throw new InvalidArgumentException("Rule $number icmp_types requires unique integer codes from 0 through 255.");
			}
			$seen[$code] = true;
		}
		return new self($value);
	}

	public function suffixes(RuleFamily $family): array {
		$selector = $family === RuleFamily::Ipv4 ? ' icmp-type ' : ' icmp6-type ';
		return array_map(static fn(int $code): string => $selector . $code, $this->codes);
	}
}
