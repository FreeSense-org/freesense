<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * strongswan.conf / swanctl.conf text from a nested array, in the layout of the pinned ipsec_strongswan_confgen(): a string
 * value is one `key = value` line, an array is a `key {` section (empty sections are left out), a value starting with `#`
 * (a comment, for example a description) or `include ` is printed without its key. One setting stays one line: control
 * characters in a comment become spaces, and a setting whose value holds a control character or a brace is skipped and
 * reported, because a line break or brace would start another setting or section.
 */
final class ConfFormatter {
	/** @var list<string> keys of skipped settings */
	private array $skipped = [];

	/** @param array<int|string,mixed> $tree */
	public function format(array $tree): string {
		$this->skipped = [];
		return $this->section($tree, '');
	}

	/** @return list<string> */
	public function skipped(): array {
		return $this->skipped;
	}

	/** @param array<int|string,mixed> $tree */
	private function section(array $tree, string $indent): string {
		$text = '';
		foreach ($tree as $key => $value) {
			if (is_array($value)) {
				if ($value === []) {
					continue;
				}
				$text .= $indent . $key . " {\n" . $this->section($value, $indent . "\t") . $indent . "}\n";
				continue;
			}
			$value = is_bool($value) ? ($value ? 'yes' : 'no') : (string)$value;
			if (str_starts_with($value, '#')) {
				$text .= $indent . (string)preg_replace('/[\x00-\x1f\x7f]+/', ' ', $value) . "\n";
				continue;
			}
			if (preg_match('/[\x00-\x1f\x7f{}]/', $value) === 1) {
				$this->skipped[] = (string)$key;
				continue;
			}
			$text .= $indent . (str_starts_with($value, 'include ') ? '' : $key . ' = ') . $value . "\n";
		}
		return $text;
	}
}
