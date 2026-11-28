<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/* Own the per-family forwarding sysctl independently of persistent storage availability. */
final readonly class IpForwarding {
	private string $switch;

	public function __construct(private Closure $command = CommandOutput::read(...), private int $family = 4, private SystemFacts $facts = new SystemInfo()) {
		$this->switch = match ($family) {
			4 => 'net.inet.ip.forwarding',
			6 => 'net.inet6.ip6.forwarding',
			default => throw new \InvalidArgumentException('Unsupported forwarding address family.'),
		};
	}

	public function enabled(): bool {
		$value = (string)$this->facts->sysctlOrNull($this->switch);
		if (!in_array($value, ['0', '1'], true)) {
			throw new RuntimeException("Could not read IPv{$this->family} forwarding state.");
		}
		return $value === '1';
	}

	public function set(bool $enabled): void {
		if ($this->enabled() === $enabled) {
			return;
		}
		$value = $enabled ? '1' : '0';
		$result = ($this->command)(['/sbin/sysctl', $this->switch . '=' . $value]);
		if ($result->exitCode !== 0 || $this->enabled() !== $enabled) {
			throw new RuntimeException("Could not confirm the IPv{$this->family} forwarding change.");
		}
	}
}
