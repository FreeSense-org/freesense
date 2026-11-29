<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use DOMDocument;
use DomainException;
use FreeSense\Config\RecordList;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The checks the Dynamic DNS, RFC 2136 and Check IP records share. */
final class RecordRules {
	/** @return array<string,string> the 1.2 "Interface" lists: assigned interfaces, then gateway groups by name */
	public static function interfaces(DOMDocument $document): array {
		$choices = [];
		foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) {
			$description = trim($binding->field('descr') ?? '');
			$choices[$role] = $description !== '' ? $description : strtoupper($role);
		}
		try {
			$groups = GatewayGroups::entries($document);
		} catch (InvalidArgumentException) {
			$groups = [];
		}
		foreach ($groups as $group) {
			$choices[$group->name] = 'GW Group ' . $group->name;
		}
		return $choices;
	}

	/** 1.2 is_domain(): dot separated labels (underscores allowed), optionally a leading "*." wildcard. */
	public static function domain(string $text, bool $wildcard = false): bool {
		if ($wildcard && str_starts_with($text, '*.')) $text = substr($text, 2);
		$text = str_ends_with($text, '.') ? substr($text, 0, -1) : $text;
		return $text !== '' && strlen($text) <= 253
			&& preg_match('/\A(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\z/i', $text) === 1;
	}

	public static function url(string $text): bool {
		return preg_match('#\Ahttps?://[^\s\x00-\x1f"\\\\]+\z#i', $text) === 1 && is_string(parse_url($text, PHP_URL_HOST));
	}

	public static function line(string $value, string $field, int $limit = 255): string {
		if (strlen($value) > $limit || preg_match('/[\x00-\x08\x0a-\x1f\x7f]/', $value) === 1 || preg_match('//u', $value) !== 1) {
			throw new InvalidField($field, "Enter one line of up to $limit characters.");
		}
		return $value;
	}

	/**
	 * The secret to store: blank keeps the saved one (forms never receive it back), otherwise both entries must match.
	 */
	public static function secret(string $value, string $confirm, ?string $saved, string $field = 'passwordfld'): ?string {
		if ($value === '' && $confirm === '') return $saved;
		if ($value !== $confirm) throw new InvalidField($field . '_confirm', 'Password and confirmed password must match.');
		if (strlen($value) > 8192 || preg_match('/[\x00\r\n]/', $value) === 1) {
			throw new InvalidField($field, 'The password cannot contain line breaks.');
		}
		return $value;
	}

	public static function requireRevision(RecordList $list, DOMDocument $document, string $revision): void {
		if (!hash_equals($list->revision($document), $revision)) {
			throw new DomainException('The saved entries changed. Refresh before continuing.');
		}
	}
}
