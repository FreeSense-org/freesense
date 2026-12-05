<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The advanced match and state options of one rule (1.2 "Advanced Options"). Matches narrow what a rule applies to; state
 * options belong to pass rules. PF text only: every value is checked here before it reaches a ruleset.
 */
final readonly class RuleOptions {
	/** Absent means keep state. `modulate` is no longer offered by the 1.2 page but a saved rule keeps it. */
	public const array STATE_TYPES = ['sloppy', 'synproxy', 'none', 'modulate'];
	public const array STATE_POLICIES = ['if-bound', 'floating'];
	/** Hosts that exceed the connection rate of a rule, blocked by a rule of their own. */
	public const string OVERLOAD_TABLE = 'virusprot';
	public const array FLAGS = ['no_sync', 'allow_options', 'disable_reply_to', 'tcp_flags_any', 'no_config_sync'];
	private const array LIMITS = ['max_states', 'max_src_nodes', 'max_src_states', 'state_timeout', 'max_src_conn', 'max_src_conn_rate',
		'max_src_conn_rate_seconds'];
	private const array RATE = ['max_src_conn_rate', 'max_src_conn_rate_seconds'];
	private const array PRIORITIES = ['vlan_prio', 'vlan_prio_set'];
	/** What a pass rule alone can carry. */
	private const array STATEFUL = ['state_type', 'state_policy', 'no_sync', 'disable_reply_to', ...self::LIMITS];
	private const int MAX_LIMIT = 2147483647;
	private const string TCP_FLAGS = '/\A[FSRPAUEW]{0,8}\/[FSRPAUEW]{1,8}\z/';
	private const string OS = '/\A[A-Za-z0-9][A-Za-z0-9 :._-]{0,63}\z/';
	private const string DSCP = '/\A(?:af[1-4][1-3]|cs[0-7]|ef|va|critical|netcontrol|lowdelay|throughput|reliability|0x[0-9a-fA-F]{1,2})\z/';

	private function __construct(private array $values) {}

	public static function fieldSchema(): array {
		$schema = ['state_type' => ['type' => 'enum', 'choices' => self::STATE_TYPES, 'required' => false],
			'state_policy' => ['type' => 'enum', 'choices' => self::STATE_POLICIES, 'required' => false],
			'os' => ['type' => 'string', 'maxBytes' => 64, 'required' => false],
			'tcp_flags' => ['type' => 'string', 'maxBytes' => 17, 'required' => false],
			'dscp' => ['type' => 'string', 'maxBytes' => 11, 'required' => false]];
		foreach (self::FLAGS as $name) {
			$schema[$name] = ['type' => 'boolean', 'required' => false];
		}
		foreach (self::LIMITS as $name) {
			$schema[$name] = ['type' => 'integer', 'min' => 1, 'max' => self::MAX_LIMIT, 'required' => false];
		}
		foreach (self::PRIORITIES as $name) {
			$schema[$name] = ['type' => 'integer', 'min' => 0, 'max' => 7, 'required' => false];
		}
		return $schema;
	}

	/** Null when the rule has none. `$local` rules (multicast and broadcast of the firewall itself) have no such options. */
	public static function fromFields(array $rule, string $protocol, bool $local, bool $fromXml, int $number): ?self {
		$values = [];
		foreach (array_keys(self::fieldSchema()) as $name) {
			if (!array_key_exists($name, $rule)) {
				continue;
			}
			$value = $rule[$name];
			if (in_array($name, self::FLAGS, true)) {
				if (!is_bool($value)) {
					throw new InvalidArgumentException("Rule $number $name must be true or false.");
				}
				if ($value) {
					$values[$name] = true;
				}
				continue;
			}
			if ($value === '') {
				continue;
			}
			$limit = in_array($name, self::LIMITS, true);
			if ($limit || in_array($name, self::PRIORITIES, true)) {
				if ($fromXml && is_string($value) && preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $value) === 1) {
					$value = (int)$value;
				}
				if (!is_int($value) || $value < ($limit ? 1 : 0) || $value > ($limit ? self::MAX_LIMIT : 7)) {
					throw new InvalidArgumentException("Rule $number $name is out of range.");
				}
			} elseif (!is_string($value) || !match ($name) {
				'state_type' => in_array($value, self::STATE_TYPES, true),
				'state_policy' => in_array($value, self::STATE_POLICIES, true),
				'os' => preg_match(self::OS, $value) === 1,
				'tcp_flags' => preg_match(self::TCP_FLAGS, $value) === 1,
				'dscp' => preg_match(self::DSCP, $value) === 1,
			}) {
				throw new InvalidArgumentException("Rule $number $name has an unsupported value.");
			}
			$values[$name] = $value;
		}
		if ($values === []) {
			return null;
		}
		if ($local) {
			throw new InvalidArgumentException("Rule $number advanced options belong to ordinary and floating rules.");
		}
		self::requireCompatible($values, $rule['action'] ?? null, $protocol, $number);
		return new self($values);
	}

	private static function requireCompatible(array $values, mixed $action, string $protocol, int $number): void {
		$given = static fn(array $names): array => array_values(array_intersect($names, array_keys($values)));
		$refuse = static function (string $field, string $reason) use ($number): never {
			throw new InvalidField($field, "Rule $number $reason");
		};
		if ($action !== 'pass' && ($names = $given(self::STATEFUL)) !== []) {
			$refuse($names[0], 'state options require a pass rule.');
		}
		if (isset($values['allow_options']) && !in_array($action, ['pass', 'match'], true)) {
			$refuse('allow_options', 'can allow IP options on a pass or match rule only.');
		}
		if ($protocol !== 'tcp' && ($names = $given(['os', 'tcp_flags', 'tcp_flags_any'])) !== []) {
			$refuse($names[0], 'operating system and TCP flag options require the TCP protocol.');
		}
		if (isset($values['tcp_flags'], $values['tcp_flags_any'])) {
			$refuse('tcp_flags', 'must match any or particular TCP flags, not both.');
		}
		if (!in_array($protocol, ['tcp', 'tcp/udp'], true) && ($names = $given(['max_src_conn', ...self::RATE])) !== []) {
			$refuse($names[0], 'limits connections and connection rates per source for TCP only.');
		}
		if (count($given(self::RATE)) === 1) {
			$refuse(isset($values['max_src_conn_rate']) ? 'max_src_conn_rate_seconds' : 'max_src_conn_rate',
				'needs both the connection rate and its number of seconds.');
		}
		$type = $values['state_type'] ?? '';
		if ($type === 'none' && ($names = $given(['state_policy', 'no_sync', ...self::LIMITS])) !== []) {
			$refuse($names[0], 'cannot limit or tune states when the state type is none.');
		}
		if (in_array($type, ['synproxy', 'modulate'], true) && $protocol !== 'tcp') {
			$refuse('state_type', 'SYN proxy and modulate state are only valid with protocol TCP.');
		}
		// The server's answer arrives on another interface than the one the proxy state was made on.
		if ($type === 'synproxy' && ($values['state_policy'] ?? '') === 'if-bound') {
			$refuse('state_policy', 'SYN proxy needs floating states.');
		}
	}

	public function record(): array {
		return $this->values;
	}

	public function disablesReplyTo(): bool {
		return isset($this->values['disable_reply_to']);
	}

	public function synproxy(): bool {
		return ($this->values['state_type'] ?? '') === 'synproxy';
	}

	/** No state: the way out is passed without state too, and the answers need a rule of their own. */
	public function stateless(): bool {
		return ($this->values['state_type'] ?? '') === 'none';
	}

	/** Whether this rule puts sources into the overload table. */
	public function overloads(): bool {
		return isset($this->values['max_src_conn_rate']);
	}

	/** The operating system match, which PF places behind the source. */
	public function source(): string {
		return isset($this->values['os']) ? " os \"{$this->values['os']}\"" : '';
	}

	/** Filter options of every line of the rule. */
	public function matches(): string {
		$text = isset($this->values['dscp']) ? " tos {$this->values['dscp']}" : '';
		$text .= isset($this->values['vlan_prio']) ? " prio {$this->values['vlan_prio']}" : '';
		$text .= isset($this->values['vlan_prio_set']) ? " set prio {$this->values['vlan_prio_set']}" : '';
		$text .= isset($this->values['allow_options']) ? ' allow-opts' : '';
		return $text . (isset($this->values['tcp_flags_any']) ? ' flags any'
			: (isset($this->values['tcp_flags']) ? " flags {$this->values['tcp_flags']}" : ''));
	}

	/**
	 * The state clause of a pass line.
	 * @param string $policy if-bound or floating, chosen by the compiler unless the rule names its own
	 * @param string $protocol the protocol of this line
	 */
	public function state(string $policy, string $protocol): string {
		$values = $this->values;
		if ($this->stateless()) {
			return ' no state';
		}
		$chosen = $values['state_policy'] ?? null;
		$options = [$this->synproxy() ? 'floating' : ($chosen ?? $policy)];
		if (($values['state_type'] ?? '') === 'sloppy') {
			$options[] = 'sloppy';
		}
		if (isset($values['no_sync'])) {
			$options[] = 'no-sync';
		}
		if (isset($values['max_src_nodes']) || isset($values['max_src_states'])) {
			$options[] = 'source-track rule';
		}
		foreach (['max_states' => 'max', 'max_src_nodes' => 'max-src-nodes', 'max_src_states' => 'max-src-states'] as $name => $word) {
			if (isset($values[$name])) {
				$options[] = "$word {$values[$name]}";
			}
		}
		// PF refuses connection limits on the UDP half of a combined rule.
		if ($protocol === 'tcp' && isset($values['max_src_conn'])) {
			$options[] = "max-src-conn {$values['max_src_conn']}";
		}
		if ($protocol === 'tcp' && isset($values['max_src_conn_rate'])) {
			$options[] = "max-src-conn-rate {$values['max_src_conn_rate']}/{$values['max_src_conn_rate_seconds']}, overload <"
				. self::OVERLOAD_TABLE . '> flush global';
		}
		if (isset($values['state_timeout'])) {
			// The timeout PF applies to an established connection of this protocol (1.2).
			$timeout = match ($protocol) { 'tcp', 'sctp' => ['tcp.established'], 'udp' => ['udp.multiple'],
				'any' => ['tcp.established', 'udp.multiple', 'other.multiple'], default => ['other.multiple'] };
			foreach ($timeout as $word) {
				$options[] = "$word {$values['state_timeout']}";
			}
		}
		$keyword = match ($values['state_type'] ?? '') { 'synproxy' => 'synproxy', 'modulate' => 'modulate', default => 'keep' };
		// The global state policy rewrites the exact text `keep state (if-bound)`; a rule's own choice must not match it.
		return " $keyword state" . ($chosen === 'if-bound' ? '' : ' ') . '(' . implode(', ', $options) . ')';
	}

	/**
	 * What the forwarding pass on the way out must repeat, or it would stop what the rule admitted on the way in. A SYN proxy
	 * answers the client itself, so the first packet to be forwarded is not a SYN.
	 * @return array<string,true>
	 */
	public function forwarding(): array {
		$loose = in_array($this->values['state_type'] ?? '', ['sloppy', 'synproxy'], true);
		return array_filter(['allow-opts' => isset($this->values['allow_options']), 'flags any' => $loose || isset($this->values['tcp_flags_any'])
			|| isset($this->values['tcp_flags']), 'sloppy' => $loose, 'no-sync' => isset($this->values['no_sync'])]);
	}
}
