<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics\Capture;

use RuntimeException;

/** Cut a classic pcap byte stream (as `tcpdump -w -` writes it) into its file header and complete records. */
final class PcapStream {
	/** A record can never be larger than the largest snapshot length tcpdump accepts. */
	private const int MAX_RECORD = 262144;

	public private(set) ?string $header = null;
	private string $buffer = '';
	private string $word = 'V';

	/** @return list<string> the records completed by these bytes, each with its record header */
	public function push(string $bytes): array {
		$this->buffer .= $bytes;
		$offset = 0;
		$length = strlen($this->buffer);
		if ($this->header === null) {
			if ($length < 24) return [];
			$magic = substr($this->buffer, 0, 4);
			$this->word = match ($magic) {
				"\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1" => 'V',
				"\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d" => 'N',
				default => throw new RuntimeException('The capture output is not a pcap stream.'),
			};
			$this->header = substr($this->buffer, 0, 24);
			$offset = 24;
		}
		$records = [];
		while ($length - $offset >= 16) {
			$size = unpack($this->word, $this->buffer, $offset + 8)[1];
			if ($size > self::MAX_RECORD) throw new RuntimeException('The capture output holds an impossible record.');
			if ($length - $offset < 16 + $size) break;
			$records[] = substr($this->buffer, $offset, 16 + $size);
			$offset += 16 + $size;
		}
		$this->buffer = substr($this->buffer, $offset);
		return $records;
	}
}
