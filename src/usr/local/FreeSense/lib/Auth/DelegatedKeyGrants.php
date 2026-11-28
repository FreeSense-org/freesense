<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMElement;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/** A delegated credential can exercise only the captured API/page grants shared by issuer and recipient. */
final class DelegatedKeyGrants {
	private static function eligible(string $grant): bool {
		return preg_match('/\A(?:page|api)-[a-z0-9_.-]{1,120}\z/',$grant) === 1;
	}

	public static function capture(array $grants): array {
		$grants = array_values(array_unique(array_filter($grants,self::eligible(...))));
		sort($grants,SORT_STRING);
		if (count($grants)>1024) throw new \DomainException('Too many API grants to delegate to this account.');
		return $grants;
	}

	public static function forOwner(DOMElement $key,?LocalPrivileges $owner): ?array {
		$uid = XmlFields::optionalText($key,'owneruid');
		$ceiling = self::read($key);
		if (($uid !== null && $uid !== $owner?->uid) || ($ceiling !== null && ($uid === null || !in_array('page-system-restapi-keys',$ceiling,true)))) {
			throw new InvalidArgumentException('The delegated credential owner or grant boundary changed.');
		}
		return $ceiling;
	}

	private static function read(DOMElement $key): ?array {
		$limits = [];
		foreach ($key->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === 'grantlimit') $limits[] = $node;
		}
		if (!$limits) return null;
		if (count($limits)!==1) throw new InvalidArgumentException('Ambiguous delegation grants.');
		$grants = [];
		foreach (XmlFields::elements($limits[0]) as $entry) {
			if ($entry->tagName!=='priv' || count($grants)>=1024) throw new InvalidArgumentException('Invalid delegation grants.');
			$text = XmlFields::text($entry);
			if (!self::eligible($text) || isset($grants[$text])) throw new InvalidArgumentException('Invalid delegated grant.');
			$grants[$text] = true;
		}
		return array_keys($grants);
	}

	public static function append(DOMElement $key, array $grants): void {
		$doc = $key->ownerDocument;
		$limit = $key->appendChild($doc->createElement('grantlimit'));
		foreach (self::capture($grants) as $grant) $limit->appendChild($doc->createElement('priv',$grant));
	}
}
