<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The System preference for PF gateway pools, plus the pinned native pool expansion limit. */
final class GatewayLoadBalancing {
	public const int MAX_POOL = 384;
	// FreeBSD's pfioc_tm.seconds is a signed 32-bit count of seconds.
	public const int MAX_SOURCE_TRACKING_TIMEOUT = 2147483647;

	public static function validTimeout(mixed $seconds): bool {
		return is_int($seconds) && $seconds >= 0 && $seconds <= self::MAX_SOURCE_TRACKING_TIMEOUT;
	}

	public static function parseTimeout(string $text): int {
		if (!preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $text) || !self::validTimeout((int)$text)) {
			throw new InvalidField('source_tracking_timeout', 'Enter a whole number of seconds from 0 to 2147483647.');
		}
		return (int)$text;
	}

	private static function system(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="system"]');
		if ($nodes->length > 1 || $nodes->item(0)?->namespaceURI !== null) throw new InvalidArgumentException('Ambiguous System settings.');
		return $nodes->item(0);
	}

	public static function draft(DOMDocument $doc): array {
		$system = self::system($doc);
		$flag = $system === null ? null : XmlFields::optionalText($system,'lb_use_sticky');
		if ($flag !== null && $flag !== '') throw new InvalidArgumentException('Invalid sticky connections setting.');
		$sticky = $flag !== null;
		$text = $system === null ? null : XmlFields::optionalText($system, 'srctrack');
		$seconds = $text === null || $text === '' ? 0 : self::parseTimeout($text);
		$revision = "freesense-gateway-sticky-v1\n".(int)$sticky.($seconds === 0 ? '' : "\n".$seconds);
		return ['revision'=>hash('sha256',$revision), 'sticky'=>$sticky, 'source_tracking_timeout'=>$seconds];
	}

	public static function save(DOMDocument $doc, string $revision, bool $sticky, ?int $timeout = null): array {
		$draft = self::draft($doc);
		if (!hash_equals($draft['revision'], $revision)) throw new DomainException('Load balancing settings changed. Refresh before saving.');
		$timeout ??= $draft['source_tracking_timeout'];
		if (!self::validTimeout($timeout)) {
			throw new InvalidField('source_tracking_timeout', 'Enter a whole number of seconds from 0 to 2147483647.');
		}
		if (!$sticky && $timeout !== $draft['source_tracking_timeout']) {
			throw new InvalidField('source_tracking_timeout', 'Enable sticky connections to change the source tracking timeout.');
		}
		if ($draft['sticky'] === $sticky && $draft['source_tracking_timeout'] === $timeout) return $draft;
		$system = self::system($doc) ?? $doc->documentElement->appendChild($doc->createElement('system'));
		$xpath = new DOMXPath($doc);
		if ($sticky !== $draft['sticky']) {
			if ($sticky) $system->appendChild($doc->createElement('lb_use_sticky'));
			else $xpath->query('lb_use_sticky',$system)->item(0)->remove();
		}
		if ($timeout !== $draft['source_tracking_timeout']) {
			$xpath->query('srctrack',$system)->item(0)?->remove();
			if ($timeout > 0) $system->appendChild($doc->createElement('srctrack', (string)$timeout));
		}
		return self::draft($doc);
	}

	/** PF gets a single next hop for failover and repeated ordered next hops for a multi-member tier. */
	public static function repetitions(array $weights): array {
		if (count($weights) < 2) return array_map(static fn(int $weight): int => 1,$weights);
		$factor = in_array(1,$weights,true) && max($weights)>1 ? 2 : 1;
		if (array_sum($weights)*$factor > self::MAX_POOL) throw new InvalidField('members','Reduce the weights in this tier to fit 384 PF pool entries.');
		return array_map(static fn(int $weight):int => $weight*$factor,$weights);
	}
}
