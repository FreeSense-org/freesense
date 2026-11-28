<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use InvalidArgumentException;
use RuntimeException;

/** One root broker owns the tickets and short-lived handles for its supervised stream worker. */
final class LanLiveSessions {
	private StatusTickets $tickets;
	private array $sessions = [];
	private ?string $epoch = null;
	private readonly Closure $clock;

	public function __construct(private readonly Closure $permit, private readonly Closure $instance,
		private readonly Closure $sample, ?Closure $clock = null, private readonly ?Closure $system = null) {
		$this->clock = $clock ?? time(...);
		$this->tickets = StatusTickets::memory($this->clock);
	}

	private function current(): ?string {
		$epoch = ($this->instance)();
		if ($epoch !== null && (!is_string($epoch) || !preg_match('/\A[a-f0-9]{64}\z/', $epoch))) {
			throw new RuntimeException('Invalid live worker instance.');
		}
		if ($epoch !== $this->epoch) {
			$this->sessions = [];
			$this->tickets = StatusTickets::memory($this->clock);
			$this->epoch = $epoch;
		}
		$now = ($this->clock)();
		$this->sessions = array_filter($this->sessions,
			static fn(array $record): bool => $now >= $record['opened'] && $now - $record['opened'] < 300);
		return $epoch;
	}

	public function available(): bool {
		try {
			return $this->current() !== null;
		} catch (\Throwable) {
			return false;
		}
	}

	public function issue(LiveEndpoint $listener, ApiIdentity $identity, string $peer): string {
		return ($this->permit)(function (DOMDocument $doc, LiveEndpoint $approved) use ($listener, $identity, $peer): string {
			$epoch = $this->current() ?? throw new RuntimeException('The live worker is unavailable.');
			$now = ($this->clock)();
			if (!hash_equals($approved->liveApproval(), $listener->liveApproval()) || !$approved->allowsClient($peer)
				|| !$approved->liveAllows($doc, $identity->credentialBinding(), $now)) {
				throw new DomainException('The paired status authorization changed.');
			}
			return $this->tickets->issue($identity, StatusTicketContext::lan($approved, $peer, $epoch));
		});
	}

	/** The fslive proof grants only redemption, reauthorization of known handles and release. */
	public function control(array $packet): array {
		return match (array_keys($packet)) {
			['op', 'ticket', 'peer', 'origin'] => $packet['op'] === 'redeem' && self::opaque($packet['ticket'])
				&& is_string($packet['peer']) && is_string($packet['origin'])
				? ['handle' => $this->redeem($packet['ticket'], $packet['peer'], $packet['origin'])] : $this->invalid(),
			['op', 'handles', 'ready', 'types'] => $packet['op'] === 'sample' ? $this->poll($packet['handles'], $packet['ready'], $packet['types']) : $this->invalid(),
			['op', 'handle'] => $packet['op'] === 'release' && self::opaque($packet['handle']) ? $this->release($packet['handle']) : $this->invalid(),
			default => $this->invalid(),
		};
	}

	private static function opaque(mixed $value): bool {
		return is_string($value) && preg_match('/\A[A-Za-z0-9_-]{43}\z/', $value) === 1;
	}

	private function invalid(): never {
		throw new InvalidArgumentException('Invalid live worker operation.');
	}

	private function redeem(string $ticket, string $peer, string $origin): ?string {
		try {
			return ($this->permit)(function (DOMDocument $doc, LiveEndpoint $endpoint) use ($ticket, $peer, $origin): ?string {
				$epoch = $this->current();
				if ($epoch === null || count($this->sessions) >= 16 || StatusTicketContext::origin($endpoint) !== $origin || !$endpoint->allowsClient($peer)) {
					return null;
				}
				$context = StatusTicketContext::lan($endpoint, $peer, $epoch);
				$binding = $this->tickets->redeem($ticket, $context);
				$now = ($this->clock)();
				if ($binding === null || !$endpoint->liveAllows($doc, $binding, $now)) {
					return null;
				}
				$handle = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
				$this->sessions[hash('sha256', $handle)] = ['context' => $context, 'binding' => $binding, 'opened' => $now];
				return $handle;
			});
		} catch (DomainException|InvalidArgumentException) {
			return null;
		}
	}

	private static function handles(mixed $values): bool {
		if (!is_array($values) || !array_is_list($values) || count($values) > 16) {
			return false;
		}
		foreach ($values as $value) {
			if (!self::opaque($value)) {
				return false;
			}
		}
		return count(array_unique($values)) === count($values);
	}

	private function poll(mixed $handles, mixed $ready, mixed $types): array {
		if (!self::handles($handles) || !self::handles($ready) || array_diff($ready, $handles)
			|| !is_array($types) || !array_is_list($types) || array_diff($types, LiveSubscription::TYPES) !== []) {
			$this->invalid();
		}
		$empty = ['authorized' => [], 'grants' => [], 'samples' => []];
		if ($handles === [] || $this->sessions === []) {
			return $empty;
		}
		try {
			return ($this->permit)(function (DOMDocument $doc, LiveEndpoint $endpoint, ?InterfaceSnapshot $snapshot = null) use ($handles, $ready, $types, $empty): array {
				$epoch = $this->current();
				if ($epoch === null) {
					return $empty;
				}
				$allowed = [];
				$grants = [];
				$now = ($this->clock)();
				foreach ($handles as $handle) {
					$key = hash('sha256', $handle);
					$record = $this->sessions[$key] ?? null;
					if ($record === null) {
						continue;
					}
					$peer = $record['context']->peer;
					if (!$endpoint->allowsClient($peer) || !$record['context']->matches(StatusTicketContext::lan($endpoint, $peer, $epoch))
						|| !$endpoint->liveAllows($doc, $record['binding'], $now)) {
						unset($this->sessions[$key]);
						continue;
					}
					$allowed[] = $handle;
					$grants[$handle] = LiveSubscription::granted(ApiIdentity::resume($doc, $record['binding'], $now));
				}
				$samples = [];
				foreach (LiveSubscription::TYPES as $type) {
					$readers = array_filter(array_intersect($allowed, $ready), static fn (string $handle): bool => in_array($type, $grants[$handle], true));
					if (!in_array($type, $types, true) || $readers === []) {
						continue;
					}
					try {
						$samples[$type] = $type === 'interfaces' ? ($this->sample)($doc, $snapshot) : ($this->system === null ? null : ($this->system)($now));
					} catch (\Throwable $e) {
						throw new RuntimeException("Could not collect live $type status.", 0, $e);
					}
				}
				return ['authorized' => $allowed, 'grants' => $grants, 'samples' => $samples];
			});
		} catch (DomainException|InvalidArgumentException) {
			$this->sessions = [];
			return $empty;
		}
	}

	private function release(string $handle): array {
		unset($this->sessions[hash('sha256', $handle)]);
		return ['released' => true];
	}
}
