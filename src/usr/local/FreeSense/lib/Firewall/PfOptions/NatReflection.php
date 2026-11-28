<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

/**
 * NAT reflection: LAN hosts reaching a port forward or 1:1 mapping through the public address. Only the pure NAT mode exists
 * (translation rules, no userland proxy). The helper adds the outbound translation that sends the reply back through the
 * firewall; without it the operator provides that outbound rule. Pure value, no rendering of its own.
 */
final readonly class NatReflection {
	public function __construct(public bool $portForwards = false, public bool $oneToOne = false, public bool $helper = false) {}

	public function isDefault(): bool {
		return !$this->portForwards && !$this->oneToOne && !$this->helper;
	}

	public function input(): array {
		return array_filter(['port_forwards' => $this->portForwards, 'one_to_one' => $this->oneToOne, 'helper' => $this->helper]);
	}

	/** @param array<string,mixed> $input */
	public static function fromInput(array $input): self {
		if ($input === [] || array_diff(array_keys($input), ['port_forwards', 'one_to_one', 'helper']) !== []
			|| in_array(false, array_map(static fn($v): bool => $v === true, $input), true)) {
			throw new \InvalidArgumentException('Invalid saved NAT reflection options.');
		}
		return new self(isset($input['port_forwards']), isset($input['one_to_one']), isset($input['helper']));
	}
}
