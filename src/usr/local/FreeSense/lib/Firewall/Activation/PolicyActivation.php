<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Aliases\AliasResolutionInterval;
use FreeSense\Firewall\Aliases\HostnameAliases;
use FreeSense\Firewall\GatewayRuleRoutes;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\Network\Interfaces\WanLeaseObserver;
use InvalidArgumentException;
use RuntimeException;

/* Own privileged loads, confirmed generations, rollback and interrupted operations. */
final readonly class PolicyActivation {
	public function __construct(private ConfigurationStore $config, private ActivationJournal $journal, private FsFirewallBackend $backend,
		private \Closure $observe = SavedCandidate::observeLease(...), ?\Closure $selectGroups = null,
		private \Closure $lookup = \FreeSense\Dns\LocalAddressLookup::query(...), private ?FallbackFirewall $fallback = null,
		private ?\Closure $vhidLive = null) {
		$this->selectGroups = $selectGroups ?? GatewayRuleRoutes::observer($config);
	}

	private \Closure $selectGroups;

	public static function forStore(ConfigurationStore $store): self {
		$observer = new WanLeaseObserver($store->directory);
		return new self($store, new ActivationJournal($store->directory), new FsFilterRuntime(), static function (DOMDocument $doc) use ($observer): WanLease {
			$lease = SavedCandidate::observeLease($doc);
			if (!$observer->supervises($lease->device)) {
				throw new ActivationConflict('Start the managed DHCP routing observer before opening incoming WAN rules.');
			}
			return $lease;
		}, fallback: new FallbackFirewall($store->directory));
	}

	/** A cold filter or the recorded fail-closed fallback holds no policy to protect: a checked candidate may replace it. */
	private function replaceable(array $native): bool {
		return (!$native['enabled'] && $native['empty']) || ($this->fallback?->matches($native) ?? false);
	}

	public function status(): array {
		return $this->config->withLockedDocument(function (DOMDocument $doc): array {
			$state = $this->journal->read();
			$native = $this->backend->inspect();
			try {
				$model = $state['current']['candidate']->hostnames ?? null;
				$cached = static fn(array $names): array => $model?->observed($names) ?? [];
				$desired = hash('sha256', SavedCandidate::fromDocument($doc, observe: $this->observe, selectGroups: $this->selectGroups, lookup: $cached, vhidLive: $this->vhidLive)->text);
			} catch (InvalidArgumentException | DomainException | RuntimeException) {
				$desired = null;
			}
			$confirmed = $state['current'];
			$active = $confirmed !== null && FsFilterFingerprint::same($native, ActivationJournal::effectiveNative($confirmed))
				? hash('sha256', ActivationJournal::effectiveCandidate($confirmed)->text) : null;
			if ($active !== null) {
				try {
					$confirmed['candidate']->requireAssignments($doc);
				} catch (InvalidArgumentException | DomainException) {
					$active = null;
				}
			}
			$result = ['configured_sha256' => $desired, 'active_sha256' => $active, 'last_confirmed_sha256' => $confirmed['sha256'] ?? null,
				'previous_sha256' => $state['previous']['sha256'] ?? null, 'pending_sha256' => $state['pending']['target']['sha256'] ?? null,
				'native' => $native];
			if (($confirmed['candidate']->leaseTuple ?? $state['pending']['target']['candidate']->leaseTuple ?? null) !== null) {
				$result['lease_return'] = $this->leaseView($doc, $state, $native);
			}
			return $result;
		});
	}

	/** Execute a dependent operation against the confirmed generation, while config and journal are locked. */
	public function withConfirmed(string $digest, callable $operation): mixed {
		return $this->activeOperation($digest, $operation);
	}

	/** A network event can use the running generation without restoring or replacing PF rules. */
	public function withActive(callable $operation, ?callable $authorize = null): mixed {
		return $this->activeOperation(null, $operation, $authorize);
	}

	private function activeOperation(?string $digest, callable $operation, ?callable $authorize = null): mixed {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($digest, $operation, $authorize): mixed {
			if ($authorize !== null) {
				$authorize($doc);
			}
			$state = $this->journal->read();
			$current = $state['current'];
			$effective = $current === null ? null : ActivationJournal::effectiveCandidate($current);
			if ($state['pending'] !== null || $effective === null || ($digest !== null && hash('sha256', $effective->text) !== $digest)
				|| !FsFilterFingerprint::same($this->backend->inspect(), ActivationJournal::effectiveNative($current))) {
				throw new ActivationConflict('Confirm the System firewall policy and resolve any pending firewall operation before applying these settings.');
			}
			try {
				$current['candidate']->requireAssignments($doc);
			} catch (InvalidArgumentException | DomainException $error) {
				throw new ActivationConflict('The assigned interfaces changed. Review and confirm the System firewall policy before applying these settings.', previous: $error);
			}
			return $operation($doc, $effective);
		});
	}

	/** Inspect the saved draft and its recognized native predecessor in one writer transaction. */
	public function reviewChange(callable $operation): mixed {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($operation): mixed {
			[$state] = $this->recognizedPredecessor();
			return $operation($doc, $state['current'] === null ? null : ActivationJournal::effectiveCandidate($state['current']));
		});
	}

	/** A health transition may replace only the active pool of an already authorized group. */
	public function reconcileGateways(): ?string {
		return $this->config->withLockedDocument(function (DOMDocument $doc): ?string {
			$state = $this->journal->read();
			$current = $state['current'];
			if (($current['candidate']->gatewayRoutes ?? null) === null) return null;
			if ($state['pending'] !== null) throw new DomainException('Recover the pending firewall operation before updating gateway selections.');
			$before = $this->backend->inspect();
			if (!FsFilterFingerprint::same($before,ActivationJournal::effectiveNative($current))) {
				throw new ActivationConflict('The native firewall differs from the confirmed gateway policy.');
			}
			return $this->updateGatewaySelection($doc,$state,$before);
		});
	}

	/** Refresh only the hostname memberships closed over by the current confirmed filter. */
	public function reconcileHostnames(?callable $due = null): ?string {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($due): ?string {
			$state = $this->journal->read();
			$target = $state['current'];
			$candidate = $target['candidate'] ?? null;
			$model = $candidate?->hostnames;
			if ($model === null) return null;
			if ($state['pending'] !== null) throw new ActivationConflict('Recover the pending firewall operation before refreshing alias hostnames.');
			if ($due !== null && !$due(AliasResolutionInterval::snapshot($doc)['seconds'], $model->sources)) return null;
			$before = $this->backend->inspect();
			if (!FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($target))) {
				throw new ActivationConflict('The native firewall differs from the confirmed alias tables.');
			}
			$candidate->requireAssignments($doc);
			$after = $candidate->withHostnames(HostnameAliases::resolve($model->sources, $model, $this->lookup));
			if ($after === $candidate) return $target['sha256'];
			$target = $this->prepareTarget($target, $after);
			return $this->begin($state, $before, $target, 'resolve', $doc);
		});
	}

	private function freshGatewayCandidate(DOMDocument $doc,SavedCandidate $candidate): SavedCandidate {
		$routes = $candidate->gatewayRoutes;
		if ($routes === null) return $candidate;
		$selected = ($this->selectGroups)($doc,$routes->keys(),$routes->authorityDigest());
		if (!$selected instanceof GatewayRuleRoutes) throw new DomainException('The approved gateway selection is unavailable.');
		return $candidate->withGatewayRoutes($selected);
	}

	/** Prepare PF fingerprints for the immutable configuration with its newly observed next hops. */
	private function gatewayTarget(DOMDocument $doc,array $target): array {
		$before = $target['candidate'];
		$after = $this->freshGatewayCandidate($doc,$before);
		return $after === $before ? $target : $this->prepareTarget($target, $after);
	}

	private function prepareTarget(array $target, SavedCandidate $after): array {
		$target['candidate'] = $after;
		$target['sha256'] = hash('sha256',$after->text);
		$target['native'] = $this->backend->withPrepared($after,static fn(array $native): array => $native);
		if ($after->leaseTuple !== null) {
			$target['closed_native'] = $this->backend->withPrepared($after->closedLeasePolicy(),static fn(array $native): array => $native);
		}
		return $target;
	}

	private function updateGatewaySelection(DOMDocument $doc,array $state,array $native): string {
		$current = $state['current'];
		$target = $this->gatewayTarget($doc,$current);
		if ($target['candidate'] !== $current['candidate']) return $this->begin($state,$native,$target,'reroute',$doc);
		return $this->reconcileTuple($doc,$state,$native);
	}

	private function recognizedPredecessor(): array {
		$state = $this->journal->read();
		if ($state['pending'] !== null) {
			throw new DomainException('A firewall operation is pending. Run recover first.');
		}
		$before = $this->backend->inspect();
		$current = $state['current'];
		// Without this a generation that can no longer be restored (reassigned interface after a reboot) left PF disabled.
		if (!$this->replaceable($before) && ($current === null || !FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($current)))) {
			throw new DomainException('Current PF state does not match the confirmed firewall generation.');
		}
		return [$state, $before];
	}

	public function apply(string $expected, ?callable $authorizeChange = null): string {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($expected, $authorizeChange): string {
			$candidate = SavedCandidate::fromDocument($doc, observe: $this->observe, selectGroups: $this->selectGroups, lookup: $this->lookup, vhidLive: $this->vhidLive);
			$hash = hash('sha256', $candidate->text);
			if ($hash !== $expected) {
				throw new DomainException('The saved firewall candidate has changed. Run check again.');
			}
			[$state, $before] = $this->recognizedPredecessor();
			$current = $state['current'];
			if ($authorizeChange !== null) {
				$authorizeChange($doc, $candidate, $current['candidate'] ?? null);
			}
			// Already loaded: only the DHCP-return phase can differ. A cold filter or the fallback must be loaded again.
			if ($current !== null && $current['sha256'] === $hash && $current['rules'] === $candidate->ruleRevision
				&& $current['nat'] === $candidate->natRevision && $current['candidate']->input() === $candidate->input()
				&& FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($current))) {
				return $this->reconcileTuple($doc, $state, $before);
			}
			return $this->backend->withPrepared($candidate, function (array $native, callable $load) use ($doc, $candidate, $hash, $state, $before): string {
				$target = ['sha256' => $hash, 'rules' => $candidate->ruleRevision, 'nat' => $candidate->natRevision,
					'candidate' => $candidate, 'native' => $native];
				if ($candidate->leaseTuple !== null) {
					$target['closed_native'] = $this->backend->withPrepared($candidate->closedLeasePolicy(),
						static fn(array $native): array => $native);
					$target['withdrawn'] = false;
				}
				return $this->begin($state, $before, $target, 'apply', $doc, $load);
			});
		});
	}

	/** Replace a confirmed generation that cannot be restored on a cold, empty filter. The caller proves it may replace it. */
	public function replaceCold(string $expected, callable $mayReplace): string {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($expected, $mayReplace): string {
			$candidate = SavedCandidate::fromDocument($doc, observe: $this->observe, selectGroups: $this->selectGroups, lookup: $this->lookup, vhidLive: $this->vhidLive);
			$hash = hash('sha256', $candidate->text);
			$state = $this->journal->read();
			$before = $this->backend->inspect();
			if ($hash !== $expected || $state['pending'] !== null || $candidate->leaseTuple !== null || $before['enabled'] || !$before['empty']
				|| !$mayReplace($state['current']['candidate'] ?? null)) {
				throw new DomainException('A cold filter can take only the saved candidate, and only over a generation the caller may replace.');
			}
			return $this->backend->withPrepared($candidate, function (array $native, callable $load) use ($doc, $candidate, $hash, $state, $before): string {
				$target = ['sha256' => $hash, 'rules' => $candidate->ruleRevision, 'nat' => $candidate->natRevision,
					'candidate' => $candidate, 'native' => $native];
				return $this->begin($state, $before, $target, 'apply', $doc, $load);
			});
		});
	}

	/**
	 * A CARP address may only exist while the loaded policy passes the peer's advertisements; otherwise both nodes become
	 * master. Adds that pass, and nothing else from the saved draft, to the confirmed generation. A cold filter (boot) takes
	 * the generation with the pass. Callers hold the configuration writer lock and set no VHID when this refuses.
	 */
	public function admitCarp(DOMDocument $doc): void {
		$state = $this->journal->read();
		$current = $state['current'];
		if ($state['pending'] !== null) {
			throw new ActivationConflict('A firewall operation is pending. Recover it before using a CARP address.');
		}
		if ($current === null) {
			throw new ActivationConflict('Apply the firewall policy before using a CARP address.');
		}
		$before = $this->backend->inspect();
		$cold = !$before['enabled'] && $before['empty'];
		if (!$cold && !FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($current))) {
			throw new ActivationConflict('The running firewall differs from the confirmed policy. Apply the firewall policy before using a CARP address.');
		}
		if ($current['candidate']->permitsCarp()) return;
		$target = $this->prepareTarget($current, $current['candidate']->withCarpPermit());
		$this->begin($state, $before, $target, 'carp', $doc);
	}

	public function rollback(string $expected, ?string $previous = null): string {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($expected, $previous): string {
			$state = $this->journal->read();
			$current = $state['current'];
			if ($current === null || $state['pending'] !== null || !in_array($expected,
				[$current['sha256'], hash('sha256', ActivationJournal::effectiveCandidate($current)->text)], true) || $state['previous'] === null) {
				throw new DomainException('Rollback requires the current confirmed digest, a previous generation and no pending operation.');
			}
			if ($previous !== null && $previous !== $state['previous']['sha256']) {
				throw new DomainException('The previous firewall generation changed. Review the active and previous policies again.');
			}
			$before = $this->backend->inspect();
			if (!FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($current))) {
				throw new DomainException('Active PF rules have changed outside the firewall service.');
			}
			$state['previous']['candidate']->requireAssignments($doc);
			$restore = $state['previous'];
			// A CARP address may still be live: an older generation keeps the pass the current one has.
			if ($current['candidate']->permitsCarp() && !$restore['candidate']->permitsCarp()) {
				$restore = $this->prepareTarget($restore, $restore['candidate']->withCarpPermit());
			}
			$target = $this->gatewayTarget($doc,$restore);
			if ($target['candidate']->leaseTuple !== null) {
				$target['withdrawn'] = !$this->openReady($doc, $target['candidate']);
			}
			return $this->begin($state, $before, $target, 'rollback', doc: $doc);
		});
	}

	public function recover(?string $expected = null): string {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($expected): string {
			$state = $this->journal->read();
			if ($expected !== null && $expected !== ($state['pending']['target']['sha256'] ?? $state['current']['sha256'] ?? null)) {
				throw new DomainException('The firewall recovery target changed. Review the current policy again.');
			}
			$before = $this->backend->inspect();
			// Re-evaluate an interrupted, uninstalled DNS-only transition independently of gateway health.
			// A cold kernel or exact predecessor still belongs to the previously confirmed operator generation.
			$pending = $state['pending'];
			if (($pending['operation'] ?? null) === 'resolve' && ($pending['target']['candidate']->gatewayRoutes ?? null) !== null
				&& !FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($pending['target']))
				&& (FsFilterFingerprint::same($before,$pending['before']) || (!$before['enabled'] && $before['empty']))) {
				$state['pending'] = null;
				$this->journal->write($state);
			}
			if ($state['pending'] !== null) {
				$target = $state['pending']['target'];
				if ($target['candidate']->gatewayRoutes !== null) {
					// Recheck health before cold replay. A recognized already-loaded target can be journaled first.
					$effective = ActivationJournal::effectiveNative($target);
					if (FsFilterFingerprint::same($before, $effective) || ($before['enabled'] && FsFilterFingerprint::awaitingTimeout($before, $effective, $state['pending']['before']))) {
						$this->finish($state,$before,$doc);
						return $this->updateGatewaySelection($doc,$this->journal->read(),$this->backend->inspect());
					}
					if (FsFilterFingerprint::same($before,$state['pending']['before']) || (!$before['enabled'] && $before['empty'])) {
						$target = $this->gatewayTarget($doc,$target);
						$state['pending']['target'] = $target;
						$this->journal->write($state);
					}
				}
				if ($target['candidate']->leaseTuple !== null && !$target['withdrawn'] && !$before['enabled'] && $before['empty']) {
					return $this->closePending($state, $before, $doc);
				}
				if ($target['candidate']->leaseTuple === null) {
					$target['candidate']->requireAssignments($doc);
				}
				return $this->finish($state, $before, $doc);
			}
			if ($state['current'] === null) {
				throw new DomainException('No firewall generation has been confirmed.');
			}
			if ($state['current']['candidate']->leaseTuple === null) {
				$state['current']['candidate']->requireAssignments($doc);
			}
			if (!FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($state['current']))
				&& ImportedConfiguration::rebuildRequested($this->config->directory)) {
				throw new DomainException('A configuration was imported: the policy confirmed before it is not restored. Apply the firewall policy.');
			}
			if (FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($state['current']))) {
				return $this->updateGatewaySelection($doc,$state,$before);
			}
			if (!$this->replaceable($before)) {
				throw new DomainException('Cannot recover over unrecognized PF rules.');
			}
			$target = $this->gatewayTarget($doc,$state['current']);
			if ($target['candidate']->leaseTuple !== null) {
				$target['withdrawn'] = true;
			}
			return $this->begin($state, $before, $target, 'restore', doc: $doc);
		});
	}

	private function observation(DOMDocument $doc): ?WanLease {
		try {
			return ($this->observe)($doc);
		} catch (InvalidArgumentException | DomainException | RuntimeException) {
			return null;
		}
	}

	private function openReady(DOMDocument $doc, SavedCandidate $candidate): bool {
		try {
			$candidate->requireAssignments($doc);
		} catch (InvalidArgumentException | DomainException) {
			return false;
		}
		return $candidate->matchesLease($this->observation($doc));
	}

	/** Only the already approved generation can change phase in response to DHCP. */
	public function reconcileDhcp(bool $withdraw = false): void {
		$this->config->withLockedDocument(function (DOMDocument $doc) use ($withdraw): void {
			$state = $this->journal->read();
			$current = $state['current'];
			$pending = $state['pending']['target'] ?? null;
			if (($current['candidate']->leaseTuple ?? null) === null && ($pending['candidate']->leaseTuple ?? null) === null) {
				return;
			}
			if ($pending !== null) {
				// This target was already approved under the writer lock. Recovery never reads a draft.
				if ($pending['candidate']->leaseTuple === null) {
					$pending['candidate']->requireAssignments($doc);
				}
				$native = $this->backend->inspect();
				if ($pending['candidate']->leaseTuple !== null && !$pending['withdrawn'] && ($withdraw || (!$native['enabled'] && $native['empty']))) {
					$this->closePending($state, $native, $doc);
				} else {
					$this->finish($state, $native, $doc);
				}
				return;
			}
			$before = $this->backend->inspect();
			if (!FsFilterFingerprint::same($before, ActivationJournal::effectiveNative($current))) {
				throw new ActivationConflict('The live firewall differs from the approved lease policy.');
			}
			$this->reconcileTuple($doc, $state, $before, $withdraw);
		});
	}

	private function reconcileTuple(DOMDocument $doc, array $state, array $native, bool $withdraw = false): string {
		$target = $state['current'];
		if ($target['candidate']->leaseTuple !== null) {
			$closed = $withdraw || !$this->openReady($doc, $target['candidate']);
			if ($target['withdrawn'] !== $closed) {
				$target['withdrawn'] = $closed;
				return $this->begin($state, $native, $target, $closed ? 'withdraw' : 'reopen', doc: $doc);
			}
		}
		return hash('sha256', ActivationJournal::effectiveCandidate($target)->text);
	}

	public function dhcpReturnStatus(callable $authorize): ?array {
		return $this->config->withLockedDocument(function (DOMDocument $doc) use ($authorize): ?array {
			$authorize($doc);
			$state = $this->journal->read();
			$current = $state['current'];
			if (($current['candidate']->leaseTuple ?? $state['pending']['target']['candidate']->leaseTuple ?? null) === null) {
				return null;
			}
			return $this->leaseView($doc, $state, $this->backend->inspect());
		});
	}

	private function leaseView(DOMDocument $doc, array $state, array $native): array {
		$current = $state['current'];
		$observed = $this->observation($doc);
		$pending = $state['pending'];
		if ($pending !== null) {
			return ['phase'=>'pending', 'gateway'=>$observed?->gateway, 'expires'=>$observed?->expiresAt, 'reason'=>'transition_pending'];
		}
		$known = FsFilterFingerprint::same($native, ActivationJournal::effectiveNative($current));
		$phase = !$known ? 'pending' : ($current['withdrawn'] ? 'withdrawn' : 'open');
		$reason = !$known ? 'native_mismatch' : ($observed === null
			? 'lease_unavailable' : ($current['candidate']->matchesLease($observed) ? 'verified' : 'tuple_changed'));
		return ['phase'=>$phase, 'gateway'=>$observed?->gateway, 'expires'=>$observed?->expiresAt, 'reason'=>$reason];
	}

	private function requireFreshGatewayCandidate(DOMDocument $doc,SavedCandidate $candidate): void {
		if ($this->freshGatewayCandidate($doc,$candidate) !== $candidate) {
			throw new DomainException('Gateway health or source changed during preparation. Refresh the firewall candidate.');
		}
	}

	private function begin(array $state, array $before, array $target, string $operation, DOMDocument $doc, ?callable $load = null): string {
		$state['pending'] = ['before' => $before, 'target' => $target, 'operation' => $operation]
			+ (($this->fallback?->matches($before) ?? false) ? ['fallback' => true] : []);
		$this->journal->write($state);
		return $this->finish($state, $before, $doc, $load);
	}

	private function finish(array $state, array $native, DOMDocument $doc, ?callable $load = null): string {
		$pending = $state['pending'];
		$target = $pending['target'];
		$effective = ActivationJournal::effectiveNative($target);
		if ($target['candidate']->leaseTuple !== null && !$target['withdrawn'] && !$this->openReady($doc, $target['candidate'])) {
			return $this->closePending($state, $native, $doc);
		}
		if (!FsFilterFingerprint::same($native, $effective)) {
			// A crash can leave the exact prepared rules loaded with filtering still disabled.
			$staged = $effective;
			$staged['enabled'] = false;
			$predecessor = $pending['before'];
			$loaded = $native['enabled'] ? $effective : $staged;
			$canRetire = ($native['enabled'] === $predecessor['enabled'])
				&& FsFilterFingerprint::pendingRules($native, $loaded, $predecessor);
			$superseded = $target['native'];
			$superseded['enabled'] = $native['enabled'];
			$closingOpen = ($pending['closing'] ?? false)
				&& FsFilterFingerprint::pendingRules($native, $superseded, $predecessor);
			if (!FsFilterFingerprint::same($native, $predecessor) && !FsFilterFingerprint::same($native, $staged) && !$canRetire
				&& !$closingOpen
				&& !FsFilterFingerprint::afterRefusal($native, $predecessor) && ($native['enabled'] || !$native['empty'])) {
				throw new DomainException('Cannot reconcile the pending operation with the current PF rules.');
			}
			$liveWithdrawal = ($target['withdrawn'] ?? false) && FsFilterFingerprint::same($native, $target['native']);
			if ($liveWithdrawal) {
				// A pending apply may already have installed its new alias tables before the lease changed.
				$predecessor = $native;
			} else {
				if ($closingOpen) $predecessor = $native;
				// A cold replay or different approval could introduce unrelated LAN, OPT or management permits.
				$target['candidate']->requireAssignments($doc);
			}
			try {
				if ($load !== null) {
					$this->requireFreshGatewayCandidate($doc,$target['candidate']);
					$native = $load($native, !$native['enabled'], $predecessor);
				} else {
					$install = function (array $expected, callable $load) use ($doc, $target, $effective, $native, $predecessor): ?array {
						if (!FsFilterFingerprint::same($expected, $effective)) {
							throw new DomainException('The native parser no longer reproduces the confirmed rule generation.');
						}
						if ($target['candidate']->leaseTuple !== null && !$target['withdrawn'] && !$this->openReady($doc, $target['candidate'])) {
							return null;
						}
						// A source timeout can finish on already-live reviewed rules before recovery refreshes group health.
						if (!$native['enabled'] || !FsFilterFingerprint::awaitingTimeout($native, $effective, $predecessor)) {
							$this->requireFreshGatewayCandidate($doc,$target['candidate']);
						}
						return $load($native, !$native['enabled'], $predecessor);
					};
					$native = $liveWithdrawal
						? $this->backend->withPreparedWithdrawal($target['candidate'], $target['native'], $install)
						: $this->backend->withPrepared(ActivationJournal::effectiveCandidate($target), $install);
				}
			} catch (\Exception $failure) {
				// A verified atomic refusal leaves the preceding kernel generation in force.
				if (!($pending['closing'] ?? false) && !in_array($pending['operation'], ['withdraw','reopen'], true)
					&& FsFilterFingerprint::same($this->backend->inspect(), $pending['before'])) {
					$state['pending'] = null;
					$this->journal->write($state);
				}
				throw $failure;
			}
			if ($native === null) {
				return $this->closePending($state, $this->backend->inspect(), $doc);
			}
			if (!FsFilterFingerprint::same($native, $effective)) {
				throw new RuntimeException('PF did not confirm the requested filter and NAT generation.');
			}
		}
		if ($target['candidate']->leaseTuple !== null && !$target['withdrawn'] && !$this->openReady($doc, $target['candidate'])) {
			return $this->closePending($state, $native, $doc);
		}
		$old = $state['current']['candidate'] ?? null;
		$activeLabel = ($target['withdrawn'] ?? false) ? null : $target['candidate']->leaseLabel;
		if ($old?->leaseLabel !== null && $old->leaseLabel !== $activeLabel) {
			$this->backend->retireLeaseStates($old, $effective);
		}
		if (($pending['closing'] ?? false) && $target['candidate']->leaseLabel !== $old?->leaseLabel) {
			$this->backend->retireLeaseStates($target['candidate'], $effective);
		}
		if ($state['current'] !== null && !in_array($pending['operation'],['reroute','resolve','restore','carp'],true) && $state['current']['sha256'] !== $target['sha256']) {
			$state['previous'] = $state['current'];
		}
		$state['current'] = $target;
		$state['pending'] = null;
		$this->journal->write($state);
		$this->fallback?->forget();
		return hash('sha256', ActivationJournal::effectiveCandidate($target)->text);
	}

	private function closePending(array $state, array $native, DOMDocument $doc): string {
		$state['pending']['closing'] = true;
		$state['pending']['target']['withdrawn'] = true;
		$this->journal->write($state);
		return $this->finish($state, $native, $doc);
	}
}
