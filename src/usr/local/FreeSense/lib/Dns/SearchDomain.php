<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Validation\TextFormat;

/** The domain the resolver appends to a name with one label, as it is written in resolv.conf. */
final class SearchDomain {
	/** The first `domain` or `search` entry of the file text, or an empty string when it names none. */
	public static function parse(string $resolvConf): string {
		foreach (preg_split('/\R/', $resolvConf) as $line) {
			if (preg_match('/\A\s*(?:domain|search)\s+([^\s#;]+)/', $line, $match) === 1) {
				$domain = strtolower(rtrim($match[1], '.'));
				return TextFormat::DnsDomain->accepts($domain) ? $domain : '';
			}
		}
		return '';
	}

	public static function system(string $path = '/etc/resolv.conf'): string {
		$text = is_file($path) ? @file_get_contents($path, false, null, 0, 8192) : false;
		return $text === false ? '' : self::parse($text);
	}

	/** The name a lookup asks for: a single label gets the domain, a longer name is already absolute. */
	public static function qualify(string $name, string $domain): string {
		return $domain === '' || str_contains($name, '.') ? $name : $name . '.' . $domain;
	}
}
