<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Validation\TextFormat;

/** Holds the already-verified file open across atomic publication of newer files. */
final readonly class FileAttachment {
	public const int MAX_BYTES = 67108864;
	// 256 MiB of input plus up to 4096 PAX/file headers, padding and gzip overhead.
	public const int MAX_ARCHIVE_BYTES = 277872640;

	public function __construct(public string $filename, public int $size, private mixed $stream, public bool $archive = false) {
		if (!TextFormat::Filename->accepts($filename) || $size < 0 || $size > ($archive ? self::MAX_ARCHIVE_BYTES : self::MAX_BYTES)
			|| !is_resource($stream) || get_resource_type($stream) !== 'stream') {
			throw new \InvalidArgumentException('Invalid file attachment.');
		}
	}

	/** @param resource $output The caller owns the destination. */
	public function copyTo(mixed $output): int {
		try {
			// An append cannot extend the announced length; a truncated source returns fewer bytes.
			$written = stream_copy_to_stream($this->stream, $output, $this->size);
			if ($written === false) throw new \RuntimeException('The file transfer failed.');
			return $written;
		} finally {
			fclose($this->stream);
		}
	}

	public function send(): void {
		$output = fopen('php://output', 'wb');
		try {
			$this->copyTo($output);
		} finally {
			fclose($output);
		}
	}
}
