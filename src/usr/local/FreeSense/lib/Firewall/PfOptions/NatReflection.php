<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

/**
 * NAT reflection: internal hosts reaching a port forward or 1:1 mapping through the public address. Port forwards use Pure NAT
 * (`portForwards`) or NAT + Proxy (`proxy`); 1:1 mappings always use translation. The helper adds the outbound translation that
 * sends the reply back through the firewall. `timeout` is the idle time of the proxy relays in seconds. Pure value.
 */
final readonly class NatReflection {
	public const int DEFAULT_TIMEOUT = 2000;

	public function __construct(public bool $portForwards = false, public bool $oneToOne = false, public bool $helper = false,
		public bool $proxy = false, public int $timeout = self::DEFAULT_TIMEOUT) {}

	/** The system default for port forwards. */
	public function mode(): string {
		return $this->proxy ? 'proxy' : ($this->portForwards ? 'purenat' : 'disable');
	}

	public function isDefault(): bool {
		return !$this->portForwards && !$this->oneToOne && !$this->helper && !$this->proxy && $this->timeout === self::DEFAULT_TIMEOUT;
	}

	public function input(): array {
		return array_filter(['port_forwards' => $this->portForwards, 'one_to_one' => $this->oneToOne, 'helper' => $this->helper,
			'proxy' => $this->proxy]) + ($this->timeout === self::DEFAULT_TIMEOUT ? [] : ['timeout' => $this->timeout]);
	}

	/** @param array<string,mixed> $input */
	public static function fromInput(array $input): self {
		$flags = array_diff_key($input, ['timeout' => true]);
		if ($input === [] || array_diff(array_keys($flags), ['port_forwards', 'one_to_one', 'helper', 'proxy']) !== []
			|| in_array(false, array_map(static fn($v): bool => $v === true, $flags), true)
			|| (isset($input['port_forwards']) && isset($input['proxy']))
			|| (array_key_exists('timeout', $input) && (!is_int($input['timeout']) || $input['timeout'] < 1 || $input['timeout'] > 86400))) {
			throw new \InvalidArgumentException('Invalid saved NAT reflection options.');
		}
		return new self(isset($input['port_forwards']), isset($input['one_to_one']), isset($input['helper']), isset($input['proxy']),
			$input['timeout'] ?? self::DEFAULT_TIMEOUT);
	}
}
