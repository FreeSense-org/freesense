<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Validation\TextFormat;

/** Accept the requested question and only its answer-section chain. Never use glue as an answer. */
final readonly class DrillReply {
	public const int MAX_BYTES = 16384;

	private function __construct(public array $values, public array $aliases) {}

	public static function parse(string $text, string $name, string $type): ?self {
		if (strlen($text) > self::MAX_BYTES || !in_array($type, ['A','AAAA','CNAME','PTR'], true)
			|| !preg_match('/^;; ->>HEADER<<- .*rcode: ([A-Z]+),/m', $text, $code)
			|| !in_array($code[1], ['NOERROR','NXDOMAIN'], true) || preg_match('/^;; flags:[^;\r\n]*\btc\b/m', $text)
			|| !self::matchesQuestion($text, $name, $type)
			|| !preg_match('/^;; ANSWER SECTION:\R(.*?)(?=^;;|\z)/ms', $text, $section)) return null;
		$aliases = $records = [];
		foreach (preg_split('/\R/', trim($section[1])) as $row) {
			if ($row === '') continue;
			$rr = preg_split('/\s+/', $row, 5);
			if (count($rr) !== 5 || $rr[2] !== 'IN' || !ctype_digit($rr[1])) return null;
			$owner = strtolower($rr[0]);
			if ($rr[3] === 'CNAME') {
				$target = strtolower($rr[4]);
				if (isset($aliases[$owner]) || !self::absoluteName($target)) return null;
				$aliases[$owner] = $target;
			} elseif ($rr[3] === $type) {
				if ($type === 'PTR') {
					if (!self::absoluteName($rr[4])) return null;
					$records[$owner][] = strtolower(substr($rr[4], 0, -1));
				} else {
					if (!filter_var($rr[4], FILTER_VALIDATE_IP, $type === 'A' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6)) return null;
					$records[$owner][] = inet_ntop(inet_pton($rr[4]));
				}
			}
		}
		$chain = [];
		$owner = $name . '.';
		while (isset($aliases[$owner])) {
			if (count($chain) >= 8 || isset($records[$owner])) return null;
			$owner = $aliases[$owner];
			$chain[] = substr($owner, 0, -1);
		}
		$values = array_values(array_unique($records[$owner] ?? []));
		if (count($values) > 16 || ($code[1] === 'NXDOMAIN' && $values)) return null;
		sort($values, SORT_STRING);
		return new self($values, $code[1] === 'NXDOMAIN' ? [] : $chain);
	}

	/** Errors such as SERVFAIL still confirm a responding server when its timed question matches. */
	public static function milliseconds(string $text, string $name, string $type): ?int {
		if (strlen($text) > self::MAX_BYTES || !self::matchesQuestion($text, $name, $type)
			|| !preg_match('/^;; ->>HEADER<<- .*rcode: [A-Z]+,/m', $text)
			|| preg_match_all('/^;; Query time:[ \t]+([0-9]{1,8})[ \t]+msec[ \t]*$/m', $text, $times) !== 1) return null;
		return (int)$times[1][0];
	}

	private static function matchesQuestion(string $text, string $name, string $type): bool {
		return preg_match('/^;; QUESTION SECTION:\R;; ([^\s]+)\h+IN\h+([A-Z]+)\h*$/m', $text, $question) === 1
			&& strtolower($question[1]) === $name . '.' && $question[2] === $type;
	}

	private static function absoluteName(string $value): bool {
		return str_ends_with($value, '.') && TextFormat::Hostname->accepts($value);
	}
}
