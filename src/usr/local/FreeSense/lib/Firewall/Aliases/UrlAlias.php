<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Validation\InvalidField;

/**
 * A downloaded alias, with the 1.2 types: `url` and `url_ports` read up to a few thousand entries from several URLs once a
 * day, `urltable` and `urltable_ports` one list on their own update frequency in days.
 */
final readonly class UrlAlias {
	public const array TYPES = ['url' => 'URL (IPs)', 'url_ports' => 'URL (Ports)', 'urltable' => 'URL Table (IPs)',
		'urltable_ports' => 'URL Table (Ports)'];
	public const int MAX_URLS = 32;
	public const int MAX_URL_BYTES = 2048;
	public const int MAX_DAYS = 128;

	private function __construct(public string $name, public string $type, public array $urls, public int $days, public array $members) {}

	public static function of(string $name, mixed $type, mixed $urls, mixed $days = null, array $members = []): self {
		AliasGraph::requireName($name);
		if (!is_string($type) || !isset(self::TYPES[$type])) {
			throw new InvalidField('type', 'Choose one of the URL alias types.');
		}
		$table = str_starts_with($type, 'urltable');
		if (!is_array($urls) || !array_is_list($urls) || !$urls || count($urls) > ($table ? 1 : self::MAX_URLS)) {
			throw new InvalidField('urls', $table ? 'A URL table takes exactly one URL.' : 'Enter 1 to ' . self::MAX_URLS . ' URLs.');
		}
		foreach ($urls as $url) {
			if (!is_string($url) || !self::validUrl($url)) {
				throw new InvalidField('urls', 'Enter http or https URLs.');
			}
		}
		$days = $table ? ($days ?? 1) : 1;
		if (!is_int($days) || $days < 1 || $days > self::MAX_DAYS) {
			throw new InvalidField('days', 'Enter an update frequency of 1 to ' . self::MAX_DAYS . ' days.');
		}
		foreach ($members as $member) {
			$valid = is_string($member) && (str_ends_with($type, '_ports') ? PortIntervals::canonicalMember($member)
				: AddressAliases::canonicalLiteral($member)) === $member;
			if (!$valid || count($members) > AddressAliases::MAX_MEMBERS) {
				throw new InvalidField('members', 'The stored list of this alias is invalid.');
			}
		}
		return new self($name, $type, $urls, $days, array_values(array_unique($members)));
	}

	public static function validUrl(string $url): bool {
		return strlen($url) <= self::MAX_URL_BYTES && preg_match('/\Ahttps?:\/\/[^\s\x00-\x20\x7f]+\z/i', $url) === 1
			&& is_string(parse_url($url, PHP_URL_HOST));
	}

	public function ports(): bool {
		return str_ends_with($this->type, '_ports');
	}

	public function table(): bool {
		return str_starts_with($this->type, 'urltable');
	}

	/** Changes when what is downloaded changes, so an edited alias is fetched at once. */
	public function source(): string {
		return hash('sha256', json_encode([$this->type, $this->urls], JSON_THROW_ON_ERROR));
	}
}
