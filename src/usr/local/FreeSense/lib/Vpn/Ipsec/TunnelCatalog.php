<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Validation\InvalidField;

/**
 * VPN > IPsec > Tunnels: the list of phase 1 entries with their phase 2 entries (the nested rows of the pinned
 * vpn_ipsec.php), the section revision for optimistic concurrency, and the list actions: delete, enable/disable and move
 * of phase 1 and phase 2 entries (ipsec_tunnels_action()), with the pinned refusals for VTI phase 2 entries whose
 * interface is assigned. Secrets (pre-shared keys, PINs) never appear in a snapshot.
 */
final class TunnelCatalog {
	/** Revision of the whole ipsec section: any change by another editor makes a stale form fail with a conflict. */
	public static function revision(DOMDocument $document): string {
		$node = (new DOMXPath($document))->query('/*/ipsec')->item(0);
		return hash('sha256', $node instanceof DOMElement ? (string)$document->saveXML($node) : '');
	}

	public static function requireRevision(DOMDocument $document, string $revision): void {
		if (!hash_equals(self::revision($document), $revision)) {
			throw new DomainException('The IPsec settings changed in another session. Reload the page and try again.');
		}
	}

	/** @return array<string,mixed> */
	public static function snapshot(DOMDocument $document, IpsecHost $host): array {
		$ipsec = new IpsecSection($document);
		$rows = [];
		foreach ($ipsec->phase1() as $p1) {
			$ikeid = IpsecSection::str($p1, 'ikeid');
			$children = [];
			foreach ($ipsec->phase2Of($ikeid) as $p2) {
				$mode = IpsecSection::str($p2, 'mode');
				$local = is_array($p2['localid'] ?? null) ? $p2['localid'] : [];
				$remote = is_array($p2['remoteid'] ?? null) ? $p2['remoteid'] : [];
				$nat = is_array($p2['natlocalid'] ?? null) ? $p2['natlocalid'] : [];
				$children[] = [
					'uniqid' => IpsecSection::str($p2, 'uniqid'), 'reqid' => IpsecSection::str($p2, 'reqid'), 'disabled' => IpsecSection::flag($p2, 'disabled'),
					'mode' => Catalog::P2_MODES[$mode] ?? $mode, 'modeValue' => $mode, 'descr' => IpsecSection::str($p2, 'descr'),
					'local' => $mode === 'transport' ? '' : Selectors::text($local) . ($nat !== [] ? ' / NAT ' . Selectors::text($nat) : ''),
					'remote' => $mode === 'transport' ? '' : Selectors::text($remote),
					'protocol' => Catalog::P2_PROTOCOLS[IpsecSection::str($p2, 'protocol')] ?? '',
					'proposal' => self::phase2Proposal($p2),
					'vtiAssigned' => $mode === 'vti' && self::vtiAssigned($document, $ipsec, $p2),
				];
			}
			$method = IpsecSection::str($p1, 'authentication_method');
			$rows[] = [
				'ikeid' => $ikeid, 'disabled' => IpsecSection::flag($p1, 'disabled'), 'mobile' => IpsecSection::flag($p1, 'mobile'),
				'descr' => IpsecSection::str($p1, 'descr'), 'iketype' => Catalog::IKE_TYPES[IpsecSection::str($p1, 'iketype')] ?? 'IKEv1',
				'interface' => IpsecSection::str($p1, 'interface') ?: 'wan',
				'remoteGateway' => IpsecSection::flag($p1, 'mobile') ? 'Mobile Clients' : IpsecSection::str($p1, 'remote-gateway'),
				'protocol' => Catalog::PROTOCOLS[IpsecSection::str($p1, 'protocol')] ?? '',
					'mode' => IpsecSection::str($p1, 'iketype') === 'ikev2' ? '' : (Catalog::NEGOTIATION[IpsecSection::str($p1, 'mode')] ?? ''),
				'authentication' => Catalog::AUTH_METHODS[$method][0] ?? $method, 'proposal' => self::phase1Proposal($p1),
				'connection' => SwanctlWriter::connectionId($p1), 'phase2' => $children,
			];
		}
		return ['revision' => self::revision($document), 'rows' => $rows, 'mobileEnabled' => $ipsec->clientEnabled(),
			'hasMobilePhase1' => count(array_filter($ipsec->phase1(), static fn(array $p1): bool => IpsecSection::flag($p1, 'mobile'))) > 0];
	}

	/** @param array<string,mixed> $p1 */
	private static function phase1Proposal(array $p1): string {
		$out = [];
		foreach (is_array($p1['encryption']['item'] ?? null) ? $p1['encryption']['item'] : [] as $item) {
			if (!is_array($item)) {
				continue;
			}
			$algo = is_array($item['encryption-algorithm'] ?? null) ? $item['encryption-algorithm'] : [];
			$name = Catalog::ENCRYPTION[IpsecSection::str($algo, 'name')][0] ?? IpsecSection::str($algo, 'name');
			$keylen = IpsecSection::str($algo, 'keylen');
			$out[] = trim($name . ($keylen !== '' ? ' (' . $keylen . ' bits)' : '') . ' ' . (Catalog::P1_HASH[IpsecSection::str($item, 'hash-algorithm')] ?? '')
				. ' DH ' . IpsecSection::str($item, 'dhgroup'));
		}
		return implode('; ', $out);
	}

	/** @param array<string,mixed> $p2 */
	private static function phase2Proposal(array $p2): string {
		$parts = [];
		foreach (is_array($p2['encryption-algorithm-option'] ?? null) ? $p2['encryption-algorithm-option'] : [] as $algo) {
			if (is_array($algo)) {
				$keylen = IpsecSection::str($algo, 'keylen');
				$parts[] = (Catalog::ENCRYPTION[IpsecSection::str($algo, 'name')][0] ?? IpsecSection::str($algo, 'name'))
					. ($keylen !== '' ? ' (' . ($keylen === 'auto' ? 'auto' : $keylen . ' bits') . ')' : '');
			}
		}
		$hashes = array_map(static fn(mixed $h): string => Catalog::P2_HASH[is_string($h) ? $h : ''] ?? '',
			is_array($p2['hash-algorithm-option'] ?? null) ? $p2['hash-algorithm-option'] : []);
		$pfs = IpsecSection::str($p2, 'pfsgroup');
		return trim(implode(', ', $parts) . ($hashes !== [] ? '; ' . implode(', ', array_filter($hashes)) : '') . ($pfs !== '' && $pfs !== '0' ? '; PFS ' . $pfs : ''), '; ');
	}

	public static function phase1Element(DOMDocument $document, string $ikeid): DOMElement {
		foreach (IpsecDom::children(IpsecDom::section($document), 'phase1') as $node) {
			if (IpsecDom::text($node, 'ikeid') === $ikeid) {
				return $node;
			}
		}
		throw new InvalidField('ikeid', 'The phase 1 entry no longer exists.');
	}

	public static function phase2Element(DOMDocument $document, string $uniqid): DOMElement {
		foreach (IpsecDom::children(IpsecDom::section($document), 'phase2') as $node) {
			if (IpsecDom::text($node, 'uniqid') === $uniqid) {
				return $node;
			}
		}
		throw new InvalidField('uniqid', 'The phase 2 entry no longer exists.');
	}

	/** Whether the VTI device of a phase 2 is assigned to an interface (is_interface_ipsec_vti_assigned()). @param array<string,mixed> $p2 */
	public static function vtiAssigned(DOMDocument $document, IpsecSection $ipsec, array $p2): bool {
		$p1 = $ipsec->phase1ById(IpsecSection::str($p2, 'ikeid'));
		if ($p1 === null) {
			return false;
		}
		$split = !IpsecSection::flag($p1, 'mobile') && (IpsecSection::str($p1, 'iketype') === 'ikev1' || IpsecSection::flag($p1, 'splitconn'));
		$device = $split ? 'ipsec' . IpsecSection::str($p2, 'reqid') : SwanctlWriter::vtiDevice($ipsec, $p1);
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/*/interfaces/*/if') ?: [] as $if) {
			if (trim($if->textContent) === $device) {
				return true;
			}
		}
		return false;
	}

	public static function deletePhase1(DOMDocument $document, string $ikeid): void {
		$ipsec = new IpsecSection($document);
		foreach ($ipsec->phase2Of($ikeid) as $p2) {
			if (self::vtiAssigned($document, $ipsec, $p2)) {
				throw new InvalidField('ikeid',
					'Cannot delete a Phase 1 which contains an active VTI Phase 2 with an interface assigned. Remove the interface assignment before deleting this P1.');
			}
		}
		$section = IpsecDom::section($document);
		$section->removeChild(self::phase1Element($document, $ikeid));
		foreach (IpsecDom::children($section, 'phase2') as $node) {
			if (IpsecDom::text($node, 'ikeid') === $ikeid) {
				$section->removeChild($node);
			}
		}
	}

	public static function deletePhase2(DOMDocument $document, string $uniqid): void {
		$node = self::phase2Element($document, $uniqid);
		$p2 = IpsecSection::element($node);
		if (is_array($p2) && IpsecSection::str($p2, 'mode') === 'vti' && self::vtiAssigned($document, new IpsecSection($document), $p2)) {
			throw new InvalidField('uniqid', 'Cannot delete a VTI Phase 2 while the interface is assigned. Remove the interface assignment before deleting this P2.');
		}
		$node->parentNode->removeChild($node);
	}

	public static function togglePhase1(DOMDocument $document, string $ikeid): void {
		$node = self::phase1Element($document, $ikeid);
		if (IpsecDom::has($node, 'disabled')) {
			IpsecDom::set($node, 'disabled', null);
			return;
		}
		$ipsec = new IpsecSection($document);
		$vti = array_filter($ipsec->phase2Of($ikeid), static fn(array $p2): bool => IpsecSection::str($p2, 'mode') === 'vti');
		if ($vti !== []) {
			foreach ($ipsec->phase2Of($ikeid) as $p2) {
				if (self::vtiAssigned($document, $ipsec, $p2)) {
					throw new InvalidField('ikeid',
						'Cannot disable a Phase 1 which contains an active VTI Phase 2 with an interface assigned. Remove the interface assignment before deleting this P1.');
				}
			}
			foreach (IpsecDom::children(IpsecDom::section($document), 'phase2') as $p2node) {
				if (IpsecDom::text($p2node, 'ikeid') === $ikeid) {
					self::setFlagAfter($p2node, 'disabled', 'reqid');
				}
			}
		}
		self::setFlagAfter($node, 'disabled', 'mode');
	}

	public static function togglePhase2(DOMDocument $document, string $uniqid): void {
		$node = self::phase2Element($document, $uniqid);
		if (IpsecDom::has($node, 'disabled')) {
			IpsecDom::set($node, 'disabled', null);
			return;
		}
		$p2 = IpsecSection::element($node);
		if (is_array($p2) && IpsecSection::str($p2, 'mode') === 'vti' && self::vtiAssigned($document, new IpsecSection($document), $p2)) {
			throw new InvalidField('uniqid', 'Cannot disable a VTI Phase 2 while the interface is assigned. Remove the interface assignment before disabling this P2.');
		}
		self::setFlagAfter($node, 'disabled', 'reqid');
	}

	/** Move a phase 1 entry one place up or down in the list (the list order is the swanctl connection order). */
	public static function movePhase1(DOMDocument $document, string $ikeid, string $direction): void {
		$node = self::phase1Element($document, $ikeid);
		$siblings = IpsecDom::children(IpsecDom::section($document), 'phase1');
		$index = array_search($node, $siblings, true);
		$target = $direction === 'up' ? ($siblings[$index - 1] ?? null) : ($siblings[$index + 1] ?? null);
		if ($target === null) {
			return;
		}
		$parent = $node->parentNode;
		if ($direction === 'up') {
			$parent->insertBefore($node, $target);
		} else {
			$parent->insertBefore($target, $node);
		}
	}

	/** Set a flag element right after another element (1.2 stored `disabled` next to its record's identity fields). */
	private static function setFlagAfter(DOMElement $node, string $flag, string $after): void {
		if (IpsecDom::has($node, $flag)) {
			return;
		}
		$element = $node->ownerDocument->createElement($flag);
		$anchor = IpsecDom::child($node, $after);
		if ($anchor !== null && $anchor->nextSibling !== null) {
			$node->insertBefore($element, $anchor->nextSibling);
		} else {
			$node->appendChild($element);
		}
	}
}
