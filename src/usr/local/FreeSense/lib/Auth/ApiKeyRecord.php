<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Bounded public metadata shared by the personal Security and System key inventories. */
final class ApiKeyRecord {
	private static function timestamp(?string $text): ?int {
		if ($text === null || $text === '') return null;
		if (!ctype_digit($text) || strlen($text) > 12 || (int)$text > 253402300799) throw new InvalidArgumentException();
		return (int)$text;
	}

	public static function metadata(DOMXPath $path, ApiIdentity $identity, DOMElement $key, int $now): array {
		$row = ['id'=>null,'current'=>false,'created'=>null,'expires'=>null,'readonly'=>false,'session'=>false,'state'=>'unavailable'];
		try {
			$id = XmlFields::optionalText($key,'id') ?? '';
			if (!TextFormat::ApiKeyId->accepts($id)) return $row;
			$row['id'] = $id;
			$row['current'] = $identity->usesKey($id);
			$row['created'] = self::timestamp(XmlFields::optionalText($key,'created'));
			$row['expires'] = self::timestamp(XmlFields::optionalText($key,'expires'));
			$row['readonly'] = XmlFields::optionalText($key,'readonly') !== null;
			$row['session'] = XmlFields::optionalText($key,'session') !== null;
			if (XmlFields::optionalText($key,'revoked') !== null) $row['state'] = 'revoked';
			elseif ($row['expires'] !== null && $row['expires'] <= $now) $row['state'] = 'expired';
			elseif ($path->evaluate('count(/freesense/restapi/apitoken[id='.DOMXPath::quote($id).'])') === 1.0
				&& preg_match('/\A[0-9a-f]{64}\z/',XmlFields::optionalText($key,'hash') ?? '')) {
				if ($path->evaluate('boolean(owneruid or grantlimit)',$key)) {
					$owner = LocalPrivileges::resolve($path,XmlFields::optionalText($key,'username') ?? '',$now);
					DelegatedKeyGrants::forOwner($key,$owner);
				}
				$row['state'] = 'active';
			}
		} catch (InvalidArgumentException) {
			// Keep malformed credentials revocable and leave unknown metadata unavailable.
		}
		return $row;
	}
}
