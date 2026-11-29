<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Nat\OutboundNat;
use Closure;
use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;
use RuntimeException;

/**
 * The factory firewall of Development 1.2: inbound WAN denied, LAN allowed to any (IPv6 too when the LAN has an
 * IPv6 address), automatic outbound NAT on the WAN. A single-interface appliance has no pass rules and no NAT: only the
 * automatic rules and the anti-lockout permit. It is saved through the ordinary writers and confirmed through
 * PolicyActivation, so it is the recovery baseline like any administrator-confirmed generation.
 *
 * The pinned block-bogon and block-private WAN options are not offered by this policy engine yet and stay off. The
 * pinned anti-lockout permit is subsumed by the LAN pass-any rule; the WebUI listener adds its own permit to the
 * compiled candidate from the paired LAN binding (SavedCandidate), so no rule here names a management port.
 */
final readonly class DefaultPolicy {
	public const string LAN_IPV4 = 'Default allow LAN to any rule';
	public const string LAN_IPV6 = 'Default allow LAN IPv6 to any rule';

	/** @param ?Closure(ConfigurationStore): void $managementHook Runs before the candidate is compiled, so the WebUI work can record its LAN binding
	 * in the configuration and have its permit compiled into the same confirmed generation. */
	public function __construct(private ConfigurationStore $store, private PolicyActivation $firewall,
		private ?Closure $managementHook = null) {}

	public static function forStore(ConfigurationStore $store, ?Closure $managementHook = null): self {
		return new self($store, PolicyActivation::forStore($store), $managementHook);
	}

	/**
	 * Create or follow the default baseline. Returns state confirmed, unchanged, waiting (no interface), operator or failed with a console message.
	 * A generation or draft the administrator owns is never replaced.
	 * @return array{state: string, sha256: ?string, message: string}
	 */
	public function ensure(): array {
		try {
			return $this->reconcile();
		} catch (DomainException | InvalidArgumentException | RuntimeException $failure) {
			return ['state' => 'failed', 'sha256' => null,
				'message' => 'The default firewall policy could not be confirmed: ' . $failure->getMessage()];
		}
	}

	private function reconcile(): array {
		if (self::management($this->store->document()) === null) {
			// The policy compiler needs the LAN, or the only interface; without one there is nothing to confirm.
			return self::result('waiting', null, 'Assign a LAN interface, or a single interface, to create the default firewall policy.');
		}
		$state = $this->firewall->status();
		if ($state['pending_sha256'] !== null) {
			return self::result('unchanged', null, 'A firewall operation is pending. Recover it from Administration tools (12).');
		}
		$stale = false;
		if ($state['last_confirmed_sha256'] !== null && $state['active_sha256'] === null) {
			// Cold boot or a flushed filter: the existing owner restores the confirmed generation first.
			try {
				$this->firewall->recover();
			} catch (DomainException | InvalidArgumentException) {
				// The assignments changed since the confirmation. A default baseline is replaced, an operator policy is not.
				$stale = true;
			}
		}
		if (!$this->owned()) {
			return self::result('operator', null, $state['last_confirmed_sha256'] === null
				? 'A saved firewall draft is waiting for the administrator to apply it. No default policy was created.'
				: 'The firewall policy is managed by the administrator and was left unchanged.');
		}
		if ($this->managementHook !== null) {
			($this->managementHook)($this->store);
		}
		$this->save();
		$status = $this->firewall->status();
		$configured = $status['configured_sha256']
			?? throw new DomainException('The saved configuration does not compile into a firewall policy.');
		if ($status['active_sha256'] === $configured) {
			return self::result('unchanged', $configured, 'The default firewall policy is already confirmed.');
		}
		$native = $status['native'];
		$digest = $stale && !$native['enabled'] && $native['empty']
			? $this->firewall->replaceCold($configured, static fn(?SavedCandidate $replaced): bool => $replaced === null || self::confirmedIsDefault($replaced))
			: $this->firewall->apply($configured);
		return self::result('confirmed', $digest, 'Default firewall policy confirmed (' . substr($digest, 0, 12) . ').');
	}

	/** True while neither the saved rules nor the confirmed generation have left the defaults. The filter need not be loaded. */
	private function owned(): bool {
		return $this->store->withLockedDocument(function (DOMDocument $doc): bool {
			$current = (new ActivationJournal($this->store->directory))->read()['current']['candidate'] ?? null;
			// An imported configuration brings its own policy, an empty one included: the defaults would widen it.
			if ((new DOMXPath($doc))->query('/freesense/system/' . ConfigurationImporter12::MARKER)->length > 0) {
				return false;
			}
			$saved = StoredPolicy::fromDocument($doc)['rules'];
			// The single-interface default has no rules at all; it also follows a default router policy (a changed assignment).
			if ($saved === [] && ApplianceTopology::of($doc)->single && ($current === null || self::confirmedIsDefault($current))) {
				return true;
			}
			return self::ownsDefaults($saved, $current);
		});
	}

	/** Save the default rules and NAT through the ordinary writers; unrelated sections stay untouched. */
	private function save(): void {
		$policy = new StoredPolicy($this->store);
		$saved = $policy->read();
		$byDescription = [];
		foreach ($saved['rules'] as $row) {
			$byDescription[$row['description'] ?? ''] = $row['id'];
		}
		$desired = [];
		foreach (self::rules($this->store->document()) as $rule) {
			$desired[] = ['enabled' => true] + $rule + (isset($byDescription[$rule['description']]) ? ['id' => $byDescription[$rule['description']]] : []);
		}
		$policy->replace($saved['revision'], $desired);
		$doc = $this->store->document();
		// Only an absent NAT section is unset. An explicit administrator choice, including disabled, stays.
		if ((new DOMXPath($doc))->query('/freesense/*[local-name()="nat"]')->length === 0 && self::binding($doc, 'lan') !== null && self::binding($doc, 'wan') !== null) {
			try {
				OutboundNat::change($this->store, OutboundNat::revision('disabled'), 'automatic');
			} catch (InvalidArgumentException) {
				// A DHCP LAN or an unusable WAN has no outbound network yet. The rules are still confirmed.
			}
		}
	}

	/** The default rule records for the assigned LAN, in order. Pure: no LAN means no rules. */
	public static function rules(DOMDocument $doc): array {
		$lan = self::binding($doc, 'lan');
		if ($lan === null) {
			return [];
		}
		$rules = [['action' => 'pass', 'source' => 'any', 'destination' => 'any', 'description' => self::LAN_IPV4]];
		if (trim($lan->field('ipaddrv6') ?? '') !== '') {
			$rules[] = ['action' => 'pass', 'source' => 'any', 'destination' => 'any', 'family' => 'inet6', 'description' => self::LAN_IPV6];
		}
		return $rules;
	}

	public static function hasWan(DOMDocument $doc): bool {
		return self::binding($doc, 'wan') !== null;
	}

	private static function management(DOMDocument $doc): ?InterfaceBinding {
		try {
			return ApplianceTopology::of($doc)->management($doc);
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	/** Empty saved rules are the administrator's choice once any generation was confirmed. */
	private static function ownsDefaults(array $saved, ?SavedCandidate $current): bool {
		if ($current !== null && !self::confirmedIsDefault($current)) {
			return false;
		}
		return $saved === [] ? $current === null || self::confirmedIsEmpty($current) : self::defaultOnly($saved);
	}

	/** A confirmed generation is the default when its approved rules are exactly the default rules. */
	private static function confirmedIsDefault(SavedCandidate $candidate): bool {
		$rules = $candidate->input()['rules'];
		return $rules === [] ? self::confirmedIsEmpty($candidate) : self::defaultOnly($rules);
	}

	/** The single-interface default: no LAN, no rules, nothing translated. */
	private static function confirmedIsEmpty(SavedCandidate $candidate): bool {
		return $candidate->lanDevice === null && $candidate->rules === [] && $candidate->translation === null
			&& $candidate->forwards === null && $candidate->oneToOne === null;
	}

	/** Every row, ignoring identity, is an enabled default rule. */
	private static function defaultOnly(array $rows): bool {
		$templates = array_map(static fn(array $rule): string => self::canonical($rule),
			[['action' => 'pass', 'source' => 'any', 'destination' => 'any', 'description' => self::LAN_IPV4],
				['action' => 'pass', 'source' => 'any', 'destination' => 'any', 'family' => 'inet6', 'description' => self::LAN_IPV6]]);
		foreach ($rows as $row) {
			if (($row['enabled'] ?? true) !== true || !in_array(self::canonical(array_diff_key($row, ['id' => true, 'enabled' => true])), $templates, true)) {
				return false;
			}
		}
		return true;
	}

	private static function canonical(array $rule): string {
		$record = PolicyRule::fromRecord($rule, 1)->record();
		ksort($record);
		return json_encode($record, JSON_THROW_ON_ERROR);
	}

	private static function binding(DOMDocument $doc, string $role): ?InterfaceBinding {
		try {
			return InterfaceBinding::forRole($doc, $role);
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	private static function result(string $state, ?string $sha256, string $message): array {
		return ['state' => $state, 'sha256' => $sha256, 'message' => $message];
	}
}
