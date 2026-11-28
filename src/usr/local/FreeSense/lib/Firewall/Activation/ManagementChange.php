<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\GatewayRuleRoutes;
use DOMDocument;
use DomainException;
use FreeSense\Live\WebUiLiveEndpoint;
use FreeSense\Auth\LanManagement;
use FreeSense\Auth\PairedStatusKey;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;

/** Limit physical-console management changes to the approved listener in the confirmed firewall policy. */
final readonly class ManagementChange {
	public function __construct(private ConfigurationStore $store, private PolicyActivation $firewall,
		private SnapshotCollector $interfaces = new SnapshotCollector()) {}

	public static function forStore(ConfigurationStore $store): self {
		return new self($store, PolicyActivation::forStore($store));
	}

	public function review(): string {
		return $this->firewall->reviewChange(fn (DOMDocument $doc, ?SavedCandidate $prior): string =>
			self::baseline(SavedCandidate::fromDocument($doc, includeManagement: false, selectGroups: GatewayRuleRoutes::observer($this->store)), $prior));
	}

	/** Commit only the change that the console reviewed. Recheck both consent and concurrent edits under lock. */
	public function apply(string $baseline, ?LanManagement $expected): string {
		$candidate = $this->store->withLockedDocument(fn(DOMDocument $doc): SavedCandidate =>
			SavedCandidate::fromDocument($doc,selectGroups: GatewayRuleRoutes::observer($this->store)));
		return $this->firewall->apply(hash('sha256', $candidate->text),
			static function (DOMDocument $doc, SavedCandidate $next, ?SavedCandidate $prior) use ($baseline, $expected): void {
				if (self::baseline($next, $prior) !== $baseline || LanManagement::fromDocument($doc) != $expected) {
					throw new DomainException('Management settings or confirmed firewall policy changed. Review again.');
				}
			});
	}

	private static function baseline(SavedCandidate $draft, ?SavedCandidate $prior): string {
		$input = $draft->input();
		unset($input['management']);
		if ($prior === null) {
			$base = SavedCandidate::fromInput($draft->ruleRevision, $draft->natRevision, $input);
			// The initial policy without any rule: the default deny, loopback and the automatic host rules (HostDefaults).
			$empty = $base->logging->base();
			if ($base->host !== null) $empty = $base->host->insertInto($empty, $base->logging) . $base->host->passes($base->logging);
			if ($base->text !== $empty) {
				throw new DomainException('Review and apply the initial firewall policy before pairing.');
			}
			return hash('sha256', $base->text);
		}
		$before = $prior->input();
		unset($before['management']);
		if ($before !== $input || $prior->ruleRevision !== $draft->ruleRevision || $prior->natRevision !== $draft->natRevision) {
			throw new DomainException('Confirm or discard unrelated firewall edits before changing LAN management.');
		}
		return hash('sha256', $prior->text);
	}

	/** The permit of the confirmed firewall generation, or null when none is confirmed or PF differs from it. */
	public function confirmedPermit(): ?array {
		try {
			return $this->firewall->withActive(static fn (DOMDocument $doc, SavedCandidate $confirmed): ?array => $confirmed->management?->input);
		} catch (\Throwable) {
			return null;
		}
	}

	/**
	 * Run service reconciliation for the WebUI or the paired status reader. The permit that the saved configuration
	 * implies must be the one in the confirmed native generation; the credential checks stay with the caller.
	 */
	public function withListener(callable $operation): mixed {
		// The fail-closed fallback passes management from the LAN: the WebUI stays reachable there to repair the policy.
		$fallback = new FallbackFirewall($this->store->directory);
		if ($fallback->recorded() && $fallback->matches((new FsFilterRuntime())->inspect())) {
			return $operation($this->store->document(), $this->interfaces->collect());
		}
		return $this->firewall->withActive(function (DOMDocument $doc, SavedCandidate $confirmed) use ($operation): mixed {
			$permit = ManagementPermit::fromDocument($doc);
			if ($permit === null || $confirmed->management === null || $confirmed->management->input !== $permit->input) {
				throw new DomainException('The LAN HTTPS firewall permit is not part of the confirmed firewall policy.');
			}
			$snapshot = $this->interfaces->collect();
			$confirmed->management->requireDevices($snapshot->devices);
			return $operation($doc, $snapshot);
		});
	}

	/** Run service reconciliation under the confirmed native generation and the same configuration read lock. */
	public function withPermit(callable $operation): mixed {
		return $this->firewall->withActive(function (DOMDocument $doc, SavedCandidate $confirmed) use ($operation): mixed {
			// The WebUI listener replaces the paired one while the WebUI is on (the same order as the listener itself).
			$endpoint = WebUiLiveEndpoint::fromDocument($doc);
			if ($endpoint !== null) {
				if ($confirmed->management === null || $confirmed->management->input !== ManagementPermit::fromDocument($doc)?->input) {
					throw new DomainException('The WebUI firewall permit is not part of the confirmed firewall policy.');
				}
			} else {
				$endpoint = LanManagement::fromDocument($doc);
				if ($endpoint === null || $endpoint->expires <= time() || $confirmed->management === null
					|| !PairedStatusKey::present($doc, $endpoint->keyId, $endpoint->expires)) {
					throw new DomainException('A current console pairing and confirmed LAN HTTPS permit are required.');
				}
			}
			$snapshot = $this->interfaces->collect();
			$confirmed->management->requireDevices($snapshot->devices);
			return $operation($doc, $endpoint, $snapshot);
		});
	}
}
