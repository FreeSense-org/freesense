<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use UnexpectedValueException;

/** Bounded incremental reader of classic libpcap, carrying only DLT_PFLOG snapshots. */
final class FilterLogPcap {
	private string $buffer = '';
	private int $snap = 0;
	private bool $little = false;
	private int $fraction = 1000000;

	public function ready(): bool {
		return $this->snap > 0;
	}

	public function push(string $bytes, callable $packet): void {
		if (strlen($bytes) > 8192) {
			throw new UnexpectedValueException('Oversized capture read.');
		}
		$this->buffer .= $bytes;
		if (!$this->ready()) {
			if (strlen($this->buffer) < 24) {
				return;
			}
			$magic = bin2hex(substr($this->buffer, 0, 4));
			$this->little = in_array($magic, ['d4c3b2a1', '4d3cb2a1'], true);
			if (!$this->little && !in_array($magic, ['a1b2c3d4', 'a1b23c4d'], true)) {
				throw new UnexpectedValueException('Unknown capture format.');
			}
			if (in_array($magic, ['4d3cb2a1', 'a1b23c4d'], true)) {
				$this->fraction = 1000000000;
			}
			[$major, $minor] = array_values(unpack($this->little ? 'v2' : 'n2', $this->buffer, 4));
			[$snap, $link] = array_values(unpack($this->little ? 'V2' : 'N2', $this->buffer, 16));
			if ($major !== 2 || $minor !== 4 || $link !== 117 || $snap < 72 || $snap > 384) {
				throw new UnexpectedValueException('Unexpected PFLOG capture header.');
			}
			$this->snap = $snap;
			$this->buffer = substr($this->buffer, 24);
		}
		$offset = 0;
		$length = strlen($this->buffer);
		while ($length - $offset >= 16) {
			[, $subsecond, $included, $wire] = array_values(unpack($this->little ? 'V4' : 'N4', $this->buffer, $offset));
			if ($subsecond >= $this->fraction || $included > $this->snap || $included > $wire || $wire > 16777216) {
				throw new UnexpectedValueException('Invalid capture record lengths.');
			}
			if ($length - $offset - 16 < $included) {
				break;
			}
			$packet(substr($this->buffer, $offset + 16, $included), $wire);
			$offset += 16 + $included;
		}
		$this->buffer = substr($this->buffer, $offset);
	}

	public function finish(): void {
		if (!$this->ready() || $this->buffer !== '') {
			throw new UnexpectedValueException('Capture ended within a header or snapshot.');
		}
	}
}
