<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The packet filter option set the policy compiler can emit: optimization, limits, state timeouts, SYN cookies, scrub and
 * the firewall switch. Every value is validated on construction and the default set renders as the empty string, so a
 * configuration that never touches these options compiles to exactly the text it compiled to before they existed.
 * Pure: no configuration, no process, no kernel.
 */
final readonly class PfOptions {
	public const int MAX_LIMIT = 2147483647;

	/** @param array<string,int> $timeouts seconds by StateTimeout value */
	public function __construct(public Optimization $optimization = Optimization::Normal, public ScrubOptions $scrub = new ScrubOptions(),
		public SynCookies $syncookies = new SynCookies(), public ?AdaptiveTimeouts $adaptive = null, public ?int $maximumStates = null,
		public ?int $maximumTableEntries = null, public ?int $maximumFragments = null, public array $timeouts = [], public bool $filterDisabled = false,
		public StatePolicy $statePolicy = StatePolicy::IfBound, public NatReflection $reflection = new NatReflection(), public bool $replyToDisabled = false,
		public ?string $hostId = null, public ?VpnScrub $vpnScrub = null,
		public ?InterfaceScrub $interfaceScrub = null) {
		if ($hostId !== null && !self::validHostId($hostId)) {
			throw new InvalidField('pfhostid', 'Use up to 8 lowercase hexadecimal digits that are not all zero.');
		}
		foreach (['maximumstates' => $maximumStates, 'maximumtableentries' => $maximumTableEntries, 'maximumfrags' => $maximumFragments] as $field => $value) {
			if ($value !== null && ($value < 1 || $value > self::MAX_LIMIT)) {
				throw new InvalidField($field, 'Enter a whole number from 1 to ' . self::MAX_LIMIT . ', or leave it empty for the default.');
			}
		}
		foreach ($timeouts as $name => $seconds) {
			$timeout = StateTimeout::tryFrom((string)$name);
			if ($timeout === null || !is_int($seconds) || $seconds < 1 || $seconds > StateTimeout::MAX_SECONDS) {
				throw new InvalidField($timeout?->element() ?? 'timeouts', 'Enter a whole number of seconds from 1 to ' . StateTimeout::MAX_SECONDS . ', or leave it empty for the default.');
			}
		}
	}

	/** The system default for the state limit: a tenth of the physical memory in megabytes, times one thousand. */
	public static function defaultMaximumStates(int $physicalBytes): int {
		$megabytes = intdiv($physicalBytes, 1048576);
		return $megabytes > 0 ? max(1000, intdiv($megabytes, 10) * 1000) : 25600;
	}

	public function isDefault(): bool {
		return $this->input() === [];
	}

	/** The packet filter `set` lines (options come first in a ruleset), one per line, or the empty string. */
	public function render(): string {
		$lines = $this->filterDisabled ? ['# FreeSense firewall disabled'] : [];
		array_push($lines, ...$this->optimization->lines());
		$cookies = $this->syncookies->line();
		if ($cookies !== null) {
			$lines[] = $cookies;
		}
		$native = [];
		foreach (StateTimeout::cases() as $timeout) {
			if (isset($this->timeouts[$timeout->value])) {
				$native[] = $timeout->native() . ' ' . $this->timeouts[$timeout->value];
			}
		}
		if ($native !== []) {
			$lines[] = 'set timeout { ' . implode(', ', $native) . ' }';
		}
		if ($this->adaptive !== null) {
			$lines[] = $this->adaptive->line();
		}
		if ($this->maximumStates !== null) {
			// The source node limit follows the state limit, as it did on the pinned Development system.
			array_push($lines, 'set limit states ' . $this->maximumStates, 'set limit src-nodes ' . $this->maximumStates);
		}
		if ($this->maximumTableEntries !== null) {
			$lines[] = 'set limit table-entries ' . $this->maximumTableEntries;
		}
		if ($this->maximumFragments !== null) {
			$lines[] = 'set limit frags ' . $this->maximumFragments;
		}
		if ($this->hostId !== null) {
			// The pfsync host identifier of System > High Availability (`hasync/pfhostid`), written as the pinned filter wrote it.
			$lines[] = 'set hostid 0x' . $this->hostId;
		}
		return $lines === [] ? '' : implode("\n", $lines) . "\n";
	}

	/** Apply the options that rewrite compiled filter text: the state policy and the reply-to switch. Default options return it unchanged. */
	public function filterText(string $filter): string {
		$filter = $this->statePolicy->apply($filter);
		return $this->replyToDisabled ? preg_replace('/ reply-to \([^()]*\)/', '', $filter) : $filter;
	}

	/**
	 * The scrub rules belong after the tables and before the translation rules; they are empty by default. The packet filter
	 * applies the first matching scrub rule, so the tunnel rules come before the `scrub all` line (the pinned order).
	 */
	public function renderScrub(): string {
		$line = $this->scrub->line();
		return ($this->vpnScrub?->lines() ?? '') . ($this->interfaceScrub?->lines($this->scrub) ?? '') . ($line === null ? '' : $line . "\n");
	}

	/** The pinned host identifier check: one to eight hexadecimal digits, not all zero (stored lowercase). */
	public static function validHostId(string $hostId): bool {
		return preg_match('/\A[0-9a-f]{1,8}\z/', $hostId) === 1 && hexdec($hostId) !== 0;
	}

	/** The non-default values only, in a fixed order: the journal form of the options. */
	public function input(): array {
		$input = [];
		if ($this->optimization !== Optimization::Normal) $input['optimization'] = $this->optimization->value;
		if ($this->scrub->noDontFragment) $input['scrub_nodf'] = true;
		if ($this->scrub->randomId) $input['scrub_rnid'] = true;
		if ($this->scrub->disabled) $input['scrub_disabled'] = true;
		if (!$this->syncookies->isDefault()) {
			$input['syncookies'] = $this->syncookies->mode;
			if ($this->syncookies->start !== null) $input['syncookies_start'] = $this->syncookies->start;
			if ($this->syncookies->end !== null) $input['syncookies_end'] = $this->syncookies->end;
		}
		if ($this->adaptive !== null) {
			$input['adaptive_start'] = $this->adaptive->start;
			$input['adaptive_end'] = $this->adaptive->end;
		}
		if ($this->maximumStates !== null) $input['max_states'] = $this->maximumStates;
		if ($this->maximumTableEntries !== null) $input['max_table_entries'] = $this->maximumTableEntries;
		if ($this->maximumFragments !== null) $input['max_fragments'] = $this->maximumFragments;
		$timeouts = [];
		foreach (StateTimeout::cases() as $timeout) {
			if (isset($this->timeouts[$timeout->value])) $timeouts[$timeout->value] = $this->timeouts[$timeout->value];
		}
		if ($timeouts !== []) $input['timeouts'] = $timeouts;
		if ($this->filterDisabled) $input['filter_disabled'] = true;
		if ($this->statePolicy !== StatePolicy::IfBound) $input['state_policy'] = $this->statePolicy->value;
		if (!$this->reflection->isDefault()) $input['nat_reflection'] = $this->reflection->input();
		if ($this->replyToDisabled) $input['reply_to_disabled'] = true;
		if ($this->hostId !== null) $input['host_id'] = $this->hostId;
		if ($this->vpnScrub !== null) $input['vpn_scrub'] = $this->vpnScrub->input();
		if ($this->interfaceScrub !== null) $input['interface_mss'] = $this->interfaceScrub->clamps;
		return $input;
	}

	/** Restore options from a journal: every key is checked and an unknown key is refused. */
	public static function fromInput(mixed $input): self {
		$invalid = new InvalidArgumentException('Invalid saved packet filter options.');
		$known = ['optimization', 'scrub_nodf', 'scrub_rnid', 'scrub_disabled', 'syncookies', 'syncookies_start', 'syncookies_end', 'adaptive_start',
			'adaptive_end', 'max_states', 'max_table_entries', 'max_fragments', 'timeouts', 'filter_disabled', 'state_policy', 'nat_reflection',
				'reply_to_disabled', 'host_id', 'vpn_scrub', 'interface_mss'];
		if (!is_array($input) || $input === [] || array_diff(array_keys($input), $known) !== []) {
			throw $invalid;
		}
		foreach (['scrub_nodf', 'scrub_rnid', 'scrub_disabled', 'filter_disabled', 'reply_to_disabled'] as $flag) {
			if (array_key_exists($flag, $input) && $input[$flag] !== true) {
				throw $invalid;
			}
		}
		foreach (['syncookies_start', 'syncookies_end', 'adaptive_start', 'adaptive_end', 'max_states', 'max_table_entries', 'max_fragments'] as $number) {
			if (array_key_exists($number, $input) && !is_int($input[$number])) {
				throw $invalid;
			}
		}
		foreach (['optimization', 'syncookies', 'state_policy'] as $text) {
			if (array_key_exists($text, $input) && !is_string($input[$text])) {
				throw $invalid;
			}
		}
		if ((array_key_exists('timeouts', $input) && (!is_array($input['timeouts']) || $input['timeouts'] === []))
			|| array_key_exists('adaptive_start', $input) !== array_key_exists('adaptive_end', $input)) {
			throw $invalid;
		}
		if ((array_key_exists('nat_reflection', $input) && !is_array($input['nat_reflection']))
			|| (array_key_exists('host_id', $input) && (!is_string($input['host_id']) || !self::validHostId($input['host_id'])))) {
			throw $invalid;
		}
		$optimization = Optimization::tryFrom($input['optimization'] ?? 'normal') ?? throw $invalid;
		$statePolicy = StatePolicy::tryFrom($input['state_policy'] ?? 'if-bound') ?? throw $invalid;
		if ($statePolicy === StatePolicy::IfBound && array_key_exists('state_policy', $input)) {
			throw $invalid;
		}
		return new self($optimization, new ScrubOptions(isset($input['scrub_nodf']), isset($input['scrub_rnid']), isset($input['scrub_disabled'])),
			new SynCookies($input['syncookies'] ?? 'never', $input['syncookies_start'] ?? null, $input['syncookies_end'] ?? null),
			array_key_exists('adaptive_start', $input) ? new AdaptiveTimeouts($input['adaptive_start'], $input['adaptive_end']) : null,
			$input['max_states'] ?? null, $input['max_table_entries'] ?? null, $input['max_fragments'] ?? null, $input['timeouts'] ?? [], isset($input['filter_disabled']), $statePolicy,
			array_key_exists('nat_reflection', $input) ? NatReflection::fromInput($input['nat_reflection']) : new NatReflection(), isset($input['reply_to_disabled']),
			$input['host_id'] ?? null, array_key_exists('vpn_scrub', $input) ? VpnScrub::fromInput($input['vpn_scrub']) : null,
			array_key_exists('interface_mss', $input) ? new InterfaceScrub(is_array($input['interface_mss']) ? $input['interface_mss'] : throw $invalid) : null);
	}
}
