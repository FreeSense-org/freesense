<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final class AliasResolutionInterval {
	public const int DEFAULT_SECONDS = 300;
	public const int MAX_SECONDS = 86400;

	public static function snapshot(DOMDocument $doc): array {
		$x = new DOMXPath($doc);
		$nodes = $x->query('/freesense/system/aliasesresolveinterval');
		if ($x->query('/freesense/system')->length > 1 || $nodes->length > 1) throw new InvalidArgumentException('Ambiguous alias resolver configuration.');
		$node = $nodes->item(0);
		$value = $node === null ? null : XmlFields::text($node);
		if ($value === null || $value === '') $seconds = self::DEFAULT_SECONDS;
		elseif (!preg_match('/\A[1-9][0-9]{0,4}\z/', $value) || (int)$value > self::MAX_SECONDS) throw new InvalidArgumentException('Invalid saved alias hostname interval.');
		else $seconds = (int)$value;
		return ['revision'=>hash('sha256',"freesense-alias-interval-v1\n$seconds"), 'seconds'=>$seconds];
	}

	public static function save(DOMDocument $doc, string $revision, int $seconds): array {
		$current = self::snapshot($doc);
		if (!hash_equals($current['revision'],$revision)) throw new DomainException('The alias resolve interval changed. Refresh before saving.');
		if ($seconds < 1 || $seconds > self::MAX_SECONDS) throw new InvalidField('seconds','Choose an interval between 1 and 86400 seconds.');
		if ($seconds === $current['seconds']) return $current;
		$system = (new DOMXPath($doc))->query('/freesense/system')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('system'));
		$node = (new DOMXPath($doc))->query('aliasesresolveinterval',$system)->item(0);
		if ($seconds === self::DEFAULT_SECONDS) $node?->parentNode?->removeChild($node);
		else {
			$node ??= $system->appendChild($doc->createElement('aliasesresolveinterval'));
			$node->textContent = (string)$seconds;
		}
		return self::snapshot($doc);
	}
}
