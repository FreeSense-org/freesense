<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use DOMDocument;
use DomainException;
use FreeSense\Config\RecordList;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;

/**
 * Check IP services (`checkipservices/checkipservice`). The factory default service is listed last; it cannot be edited or
 * deleted, only switched off (`checkipservices/disable_factory_default`). The first enabled entry is used.
 */
final class CheckIpServices {
	public const array FACTORY = ['name' => 'Default', 'url' => 'http://checkip.dyndns.org', 'descr' => 'Default Check IP Service'];

	public static function list(): RecordList {
		return new RecordList('checkipservices', 'checkipservice', 64);
	}

	public static function factoryEnabled(DOMDocument $document): bool {
		$section = self::list()->container($document);
		return $section === null || XmlFields::child($section, 'disable_factory_default') === null;
	}

	/** @return list<array<string,string>> the saved records */
	public static function saved(DOMDocument $document): array {
		return self::list()->rows($document);
	}

	/** @return ?array<string,string> the service Dynamic DNS asks, or null when every one is disabled */
	public static function active(DOMDocument $document): ?array {
		foreach (self::saved($document) as $row) {
			if (isset($row['enable'])) return $row;
		}
		return self::factoryEnabled($document) ? self::FACTORY + ['enable' => ''] : null;
	}

	/** @param array<string,mixed> $v */
	public static function save(DOMDocument $document, string $revision, ?int $index, array $v): void {
		RecordRules::requireRevision(self::list(), $document, $revision);
		$old = $index === null ? null : (self::saved($document)[$index] ?? throw new DomainException('The service no longer exists.'));
		$name = trim((string)$v['name']);
		if (preg_match('/\A[A-Za-z0-9_]{1,31}\z/', $name) !== 1) {
			throw new InvalidField('name', 'The name may only consist of the characters "a-z, A-Z, 0-9 and _".');
		}
		$url = trim((string)$v['url']);
		if (strlen($url) > 2048 || !RecordRules::url($url)) throw new InvalidField('url', 'The Check IP Service URL is not valid.');
		$password = RecordRules::secret((string)$v['passwordfld'], (string)$v['passwordfld_confirm'], $old['password'] ?? null) ?? '';
		$username = RecordRules::line((string)$v['username'], 'username');
		// Without a user name there is no account whose password could be sent.
		if ($username === '') $password = '';
		$list = self::list();
		$record = $index === null ? $list->append($document) : $list->elements($document)[$index];
		$values = ['enable' => $v['enable'] === true, 'name' => $name, 'url' => $url, 'username' => $username, 'password' => $password,
			'verifysslpeer' => $v['verifysslpeer'] === true, 'descr' => RecordRules::line((string)$v['descr'], 'descr')];
		if (array_key_exists('curl_proxy', $v)) $values['curl_proxy'] = $v['curl_proxy'] === true;
		RecordList::write($record, $values);
	}

	public static function remove(DOMDocument $document, string $revision, int $index): void {
		RecordRules::requireRevision(self::list(), $document, $revision);
		self::list()->remove($document, $index);
	}

	/** `$index` null toggles the factory default service. */
	public static function toggle(DOMDocument $document, string $revision, ?int $index): bool {
		RecordRules::requireRevision(self::list(), $document, $revision);
		if ($index === null) {
			$section = self::list()->container($document)
				?? $document->documentElement->appendChild($document->createElement('checkipservices'));
			$enabled = !self::factoryEnabled($document);
			RecordList::write($section, ['disable_factory_default' => !$enabled]);
			return $enabled;
		}
		$record = self::list()->elements($document)[$index] ?? throw new DomainException('The service no longer exists.');
		$enabled = !isset(RecordList::fields($record)['enable']);
		RecordList::write($record, ['enable' => $enabled]);
		return $enabled;
	}
}
