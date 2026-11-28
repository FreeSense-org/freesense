<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use FreeSense\System\Networking\NetworkingSettings;
use InvalidArgumentException;

/**
 * System > Advanced > Networking "Allow IPv6" turned off: the pinned "Block all IPv6" rules. The loopback pass that opens
 * every policy still lets local IPv6 through (the pinned "Allow IPv6 on loopback"); the block follows it and precedes every
 * permit. Allowed IPv6 adds nothing, so the compiled text is unchanged when the switch is on.
 */
final readonly class Ipv6Blocking {
	public static function fromDocument(DOMDocument $doc): ?self {
		return NetworkingSettings::ipv6Allowed($doc) ? null : new self();
	}

	public static function fromInput(mixed $input): self {
		if ($input !== true) {
			throw new InvalidArgumentException('Invalid confirmed IPv6 blocking.');
		}
		return new self();
	}

	public function input(): bool {
		return true;
	}

	public function render(DefaultRuleLogging $logging): string {
		return 'block drop' . ($logging->block ? ' log' : '') . ' quick inet6 all';
	}
}
