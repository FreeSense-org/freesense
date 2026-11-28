<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\ManagementPermit;
use Throwable;

/**
 * Turn the WebUI on or off through the confirmed firewall path: review the baseline, save the choice, apply the
 * permit. Every step reports in words an operator can act on; none of them changes the firewall when the baseline is
 * not confirmed.
 */
final readonly class WebUiLifecycle {
	/**
	 * @param Closure(): string $review Reviews the firewall baseline; throws when unrelated edits or no initial policy exist.
	 * @param Closure(string, ?LanManagement): string $apply Commits the permit that the saved configuration implies.
	 * @param Closure(): ?array $confirmed The permit tuple of the confirmed firewall generation, or null.
	 */
	public function __construct(private ConfigurationStore $store, private Closure $review, private Closure $apply, private Closure $confirmed) {}

	/** Default-on: adopt the choice when prerequisites hold and the permit is not yet in the confirmed policy. */
	public function adopt(): string {
		$resolution = WebUiSettings::resolve($this->store->document());
		if (!$resolution->wanted()) {
			return $resolution->explain();
		}
		if ($resolution->active() && ($this->confirmed)() === $resolution->permit()) {
			return $resolution->explain();
		}
		return $this->enable(null);
	}

	public function enable(?int $port): string {
		$doc = $this->store->document();
		$port ??= WebUiSettings::resolve($doc)->port;
		$prerequisites = WebUiSettings::prerequisites($doc, $port);
		if ($prerequisites instanceof WebUiState) {
			return (new WebUiResolution($prerequisites, null, $port))->explain();
		}
		try {
			$baseline = ($this->review)();
		} catch (DomainException $e) {
			return 'The WebUI was not enabled. Firewall baseline not confirmed: ' . $e->getMessage();
		} catch (Throwable) {
			return 'The WebUI was not enabled. The firewall baseline could not be reviewed.';
		}
		$pairing = LanManagement::fromDocument($doc);
		try {
			$this->store->editDocument(static function (DOMDocument $locked) use ($port): void {
				$check = WebUiSettings::prerequisites($locked, $port);
				if ($check instanceof WebUiState) {
					throw new DomainException((new WebUiResolution($check, null, $port))->explain());
				}
				WebUiSettings::setMode($locked, 'enabled', $port);
			});
		} catch (DomainException $e) {
			return $e->getMessage();
		}
		try {
			($this->apply)($baseline, $pairing);
		} catch (Throwable) {
			return 'The WebUI is saved but its firewall permit is not confirmed. Review the firewall, then retry from console option 3.';
		}
		return 'The WebUI is enabled.';
	}

	public function disable(): string {
		$pairing = LanManagement::fromDocument($this->store->document());
		try {
			$baseline = ($this->review)();
		} catch (Throwable) {
			$baseline = null;
		}
		$this->store->editDocument(static function (DOMDocument $locked): void {
			WebUiSettings::setMode($locked, 'disabled');
		});
		try {
			if ($baseline === null) {
				throw new DomainException();
			}
			($this->apply)($baseline, $pairing);
			$permit = 'The firewall permit was updated.';
		} catch (Throwable) {
			$permit = 'Review the active firewall, then retry to remove its WebUI permit.';
		}
		return 'The WebUI is disabled. ' . $permit;
	}

	/** Test seam for the permit that this document implies. */
	public static function permitOf(DOMDocument $doc): ?array {
		return ManagementPermit::fromDocument($doc)?->input;
	}
}
