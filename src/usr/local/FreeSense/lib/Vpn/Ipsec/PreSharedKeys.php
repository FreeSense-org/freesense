<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * VPN > IPsec > Pre-Shared Keys (`ipsec/mobilekey`), following the pinned ipsec_psk_save()/ipsec_psk_delete(): an entry is
 * addressed by its list position, the identifier is unique and may not be a user name, the list stays sorted by
 * identifier as 1.2 sorted it when the tab was saved. Users with a stored IPsec key are listed read-only like 1.2 did.
 * The list never carries the keys: the editor shows them as a sensitive field that keeps the stored key when left empty.
 */
final class PreSharedKeys {
	public const array MANAGED = ['ident', 'type', 'pre-shared-key', 'ident_type', 'pool_address', 'pool_netbits', 'dns_address'];

	/** @return array{revision:string,rows:list<array<string,mixed>>,users:list<string>} */
	public static function snapshot(DOMDocument $document): array {
		$rows = [];
		foreach ((new IpsecSection($document))->mobileKeys() as $index => $key) {
			$rows[] = ['id' => (string)$index, 'ident' => IpsecSection::str($key, 'ident'), 'type' => IpsecSection::str($key, 'type'),
				'identType' => IpsecSection::str($key, 'ident_type'), 'poolAddress' => IpsecSection::str($key, 'pool_address'),
				'poolNetbits' => IpsecSection::str($key, 'pool_netbits'), 'dnsAddress' => IpsecSection::str($key, 'dns_address')];
		}
		$users = [];
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/*/system/user[ipsecpsk != ""]') ?: [] as $user) {
			$users[] = trim($xpath->evaluate('string(name)', $user));
		}
		return ['revision' => TunnelCatalog::revision($document), 'rows' => $rows, 'users' => $users];
	}

	/** @param array<string,mixed> $v */
	public static function save(DOMDocument $document, ?string $id, array $v): void {
		$s = static fn(string $k): string => is_string($v[$k] ?? null) ? trim($v[$k]) : '';
		$section = IpsecDom::section($document);
		$nodes = IpsecDom::children($section, 'mobilekey');
		$node = null;
		if ($id !== null) {
			$node = ctype_digit($id) ? ($nodes[(int)$id] ?? null) : null;
			if ($node === null) {
				throw new InvalidField('ident', 'The selected pre-shared key no longer exists.');
			}
		}
		$ident = $s('ident');
		$psk = is_string($v['psk'] ?? null) ? $v['psk'] : '';
		if ($psk === '' && $node !== null) {
			$psk = IpsecDom::text($node, 'pre-shared-key');
		}
		if ($ident === '') {
			throw new InvalidField('ident', 'The field Identifier is required.');
		}
		if ($psk === '') {
			throw new InvalidField('psk', 'The field Pre-Shared Key is required.');
		}
		if (preg_match('/[^a-zA-Z0-9@.\-]/', $ident) === 1) {
			throw new InvalidField('ident', 'The identifier contains invalid characters.');
		}
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/*/system/user/name') ?: [] as $name) {
			if (trim($name->textContent) === $ident) {
				throw new InvalidField('ident', 'A user with this name already exists. Add the key to the user instead.');
			}
		}
		$type = $s('type');
		if (!array_key_exists($type, Catalog::KEY_TYPES)) {
			throw new InvalidField('type', 'A valid secret type must be selected.');
		}
		if (preg_match('/\A[\x20-\x7e]*\z/', $psk) !== 1) {
			throw new InvalidField('psk', 'Pre-Shared Key contains invalid characters.');
		}
		$identType = $s('ident_type');
		if ($identType !== '' && !array_key_exists($identType, Catalog::KEY_ID)) {
			throw new InvalidField('ident_type', 'A valid identifier type must be selected.');
		}
		$pool = $s('pool_address');
		$bits = $s('pool_netbits');
		$dns = $s('dns_address');
		if ($pool !== '' && filter_var($pool, FILTER_VALIDATE_IP) === false) {
			throw new InvalidField('pool_address', "A valid IP address for 'Virtual Address Pool' must be specified.");
		}
		if ($bits !== '' && (!ctype_digit($bits) || (int)$bits > 32)) {
			throw new InvalidField('pool_netbits', "A valid mask for 'Virtual Address Pool' must be specified.");
		}
		if ($dns !== '' && filter_var($dns, FILTER_VALIDATE_IP) === false) {
			throw new InvalidField('dns_address', "A valid IP address for 'DNS Server' must be specified.");
		}
		foreach ($nodes as $other) {
			if ($other !== $node && IpsecDom::text($other, 'ident') === $ident) {
				throw new InvalidField('ident', 'Another entry with the same identifier already exists.');
			}
		}
		$node ??= IpsecDom::insert($section, 'mobilekey');
		IpsecDom::rebuild($node, [['ident', $ident], ['type', $type], ['pre-shared-key', $psk], ['ident_type', $identType],
			['pool_address', $pool], ['pool_netbits', $bits], ['dns_address', $dns]], self::MANAGED);
	}

	public static function delete(DOMDocument $document, string $id): void {
		$nodes = IpsecDom::children(IpsecDom::section($document), 'mobilekey');
		$node = ctype_digit($id) ? ($nodes[(int)$id] ?? null) : null;
		if ($node === null) {
			throw new InvalidField('id', 'The selected pre-shared key no longer exists.');
		}
		$node->parentNode->removeChild($node);
	}

	/** @return array<string,string>|null the editor values of one key, without the secret */
	public static function editor(DOMDocument $document, string $id): ?array {
		foreach (self::snapshot($document)['rows'] as $row) {
			if ($row['id'] === $id) {
				return $row;
			}
		}
		return null;
	}
}
