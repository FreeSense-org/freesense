<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

/** The state table optimization of the packet filter (`set optimization`). Normal is the packet filter default and emits nothing. */
enum Optimization: string {
	case Normal = 'normal';
	case HighLatency = 'high-latency';
	case Aggressive = 'aggressive';
	case Conservative = 'conservative';

	/** A stored value that is not a known name (for example from a restored backup) is the default, never packet filter syntax. */
	public static function fromStored(?string $text): self {
		return self::tryFrom($text ?? '') ?? self::Normal;
	}

	/** @return list<string> */
	public function lines(): array {
		if ($this === self::Normal) {
			return [];
		}
		$lines = ['set optimization ' . $this->value];
		// The conservative profile also keeps UDP states longer; explicit timeouts follow and win.
		if ($this === self::Conservative) {
			$lines[] = 'set timeout { udp.first 300, udp.single 150, udp.multiple 900 }';
		}
		return $lines;
	}
}
