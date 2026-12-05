<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use Closure;
use RuntimeException;
use UnexpectedValueException;

/** A small token bucket bounds disk writes even if a logged rule matches continuously. */
final class FilterLogWorker {
	private const int BURST = 64;
	private const int RATE = 16;
	private float $tokens = self::BURST;
	private int $last = 0;
	private array $counts = FilterLogHeartbeat::ZERO;

	/** @param bool $ignoreIpOptions the pinned `nologipoptions`: packets blocked for IP options (reason 8, `filterlog -r 8` in 1.2) are not logged */
	public function __construct(private readonly Closure $emit, private readonly bool $ignoreIpOptions = false) {}

	public function consume(string $frame, int $size, int $now): void {
		if ($this->ignoreIpOptions && strlen($frame) > 3 && ord($frame[3]) === 8) return;
		if ($this->last !== 0) {
			$this->tokens = min(self::BURST, $this->tokens + max(0, $now - $this->last) * self::RATE / 1000000000);
		}
		$this->last = $now;
		if ($this->tokens < 1) {
			++$this->counts['rate_limited'];
			return;
		}
		--$this->tokens;
		try {
			$csv = FilterLogFrame::csv($frame, $size);
		} catch (UnexpectedValueException) {
			++$this->counts['malformed'];
			return;
		}
		if (!($this->emit)($csv)) {
			throw new RuntimeException('The filter log storage channel is unavailable.');
		}
		++$this->counts['accepted'];
	}

	public function counts(): array {
		return $this->counts;
	}

	public function run(mixed $input, mixed $heartbeat): void {
		$pcap = new FilterLogPcap();
		$lastWrite = 0;
		$ready = false;
		if (!stream_set_blocking($input, false)) {
			throw new RuntimeException('The packet stream is unavailable.');
		}
		try {
			while (!feof($input)) {
				$reads = [$input];
				$writes = $except = null;
				$count = stream_select($reads, $writes, $except, 1);
				if ($count === false) {
					throw new RuntimeException('Capture wait failed.');
				}
				if ($count > 0) {
					$chunk = fread($input, 8192);
					if ($chunk === false) {
						throw new RuntimeException('Capture read failed.');
					}
					$pcap->push($chunk, fn(string $frame, int $size) => $this->consume($frame, $size, hrtime(true)));
				}
				$now = hrtime(true);
				if ($pcap->ready() !== $ready || $now - $lastWrite >= 1000000000) {
					$ready = $pcap->ready();
					FilterLogHeartbeat::write($heartbeat, $ready, $this->counts);
					$lastWrite = $now;
				}
			}
			$pcap->finish();
		} finally {
			FilterLogHeartbeat::write($heartbeat, false, $this->counts);
		}
	}
}
