<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use Closure;
use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use InvalidArgumentException;

/** Atomically edit the paired credential and the approval observed by the physical operator. */
final readonly class ConsoleEnrollment {
	public function __construct(private ConfigurationStore $store, private Closure $now = time(...)) {}

	public function enroll(LanManagement $proposed, string $verifier): void {
		$this->store->editDocument(function (DOMDocument $doc) use ($proposed, $verifier): void {
			$this->compare($doc, null);
			$this->requireCurrent($doc, $proposed);
			PairedStatusKey::issue($doc, $proposed->keyId, $verifier, $proposed->expires, true);
			$doc->documentElement->appendChild($proposed->element($doc));
		});
	}

	public function rotate(LanManagement $expected, string $id, string $verifier, int $expires): LanManagement {
		return $this->store->editDocument(function (DOMDocument $doc) use ($expected, $id, $verifier, $expires): LanManagement {
			$this->compare($doc, $expected);
			$next = $expected->withKey($id, $expires);
			$this->requireCurrent($doc, $next);
			if (!PairedStatusKey::present($doc, $expected->keyId, $expected->expires)) {
				throw new InvalidArgumentException('The old paired credential was changed. Disable and enroll again.');
			}
			PairedStatusKey::issue($doc, $id, $verifier, $expires, false);
			PairedStatusKey::retire($doc, $expected->keyId, false);
			$old = (new DOMXPath($doc))->query('/freesense/lan_management')->item(0);
			$old->replaceWith($next->element($doc));
			return $next;
		});
	}

	public function revoke(LanManagement $expected): void {
		$this->store->editDocument(function (DOMDocument $doc) use ($expected): void {
			$this->compare($doc, $expected);
			PairedStatusKey::retire($doc, $expected->keyId, true);
			(new DOMXPath($doc))->query('/freesense/lan_management')->item(0)->remove();
		});
	}

	private function compare(DOMDocument $doc, ?LanManagement $expected): void {
		$current = LanManagement::fromDocument($doc);
		if ($expected === null ? $current !== null : !$expected->sameApproval($current)) {
			throw new DomainException('The LAN pairing changed. Reopen the physical console action.');
		}
	}

	private function requireCurrent(DOMDocument $doc, LanManagement $endpoint): void {
		$endpoint->requireBinding($doc);
		if ($endpoint->expires <= ($this->now)()) {
			throw new InvalidArgumentException('The new LAN credential has already expired.');
		}
	}
}
