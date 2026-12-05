<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use DOMDocument;
use DOMXPath;
use InvalidArgumentException;

/* Menu facts read from the configuration document. Host facts (none today) are supplied by the caller. */
final readonly class DocumentMenuFacts implements MenuFacts {
	public function __construct(private DOMDocument $document, private bool $dhcpServerFeature = true) {}

	public function holds(string $condition): bool {
		$xpath = new DOMXPath($this->document);
		return match ($condition) {
			'dhcp-enabled', 'dhcpv6-enabled' => $this->dhcpServerFeature,
			'wireless-present' => $xpath->evaluate('count(/freesense/interfaces/*/wireless)') > 0 || $this->hasClone(),
			'multi-interface' => $xpath->evaluate('count(/freesense/interfaces/*)') > 1,
			'assignable-interfaces' => $xpath->evaluate('count(/freesense/system/webgui/noassigninterfaces)') === 0.0,
			default => throw new InvalidArgumentException("Unknown menu condition $condition."),
		};
	}

	/**
	 * What the generated tab strips filter on: the IPv4 mode (`static` with its prefix length, or the configured keyword), the IPv6 mode
	 * (`static` for a global or unique-local address, `track6`, the keyword, or `none`) and whether the interface is wireless.
	 * @return array{ipv4:string,prefix4:int,ipv6:string,wireless:bool,unserved?:true}
	 */
	private function addressing(\DOMNode $node): array {
		$field = static fn(string $name): string => trim($node->getElementsByTagName($name)->item(0)?->textContent ?? '');
		$v4 = $field('ipaddr');
		$prefix = (int)$field('subnet');
		$v6 = $field('ipaddrv6');
		return [
			'ipv4' => filter_var($v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? 'static' : $v4,
			'prefix4' => $prefix,
			'ipv6' => filter_var($v6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && !str_starts_with(strtolower($v6), 'fe80:') ? 'static' : ($v6 === '' ? 'none' : $v6),
			'wireless' => $node->getElementsByTagName('wireless')->length > 0 || $this->isCloneDevice($field('if')),
		] + ($node->getElementsByTagName('enable')->length > 0 && $field('upstream4') === '' && $field('gateway') === '' ? [] : ['unserved' => true]);
	}

	private function isCloneDevice(string $device): bool {
		return $device !== '' && (new DOMXPath($this->document))->evaluate('count(/freesense/wireless/clone[cloneif=' . self::literal($device) . '])') > 0;
	}

	private static function literal(string $text): string {
		return preg_match('/\A[A-Za-z0-9_.-]+\z/', $text) === 1 ? "'$text'" : "''";
	}

	/** An interface assigned to a wireless clone is wireless even before its network is configured. */
	private function hasClone(): bool {
		return (new DOMXPath($this->document))->evaluate('count(/freesense/wireless/clone)') > 0;
	}

	public function interfaces(): array {
		$result = [];
		foreach ((new DOMXPath($this->document))->query('/freesense/interfaces/*') as $node) {
			if ($node->getElementsByTagName('ovpn')->length > 0) {
				continue;
			}
			$descr = trim($node->getElementsByTagName('descr')->item(0)?->textContent ?? '');
			$result[] = ['id' => $node->nodeName, 'label' => $descr !== '' ? $descr : strtoupper($node->nodeName)] + $this->addressing($node);
		}
		return $result;
	}
}
