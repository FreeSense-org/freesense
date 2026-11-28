<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

/** Newsyslog's fixed on-disk archive types and their bounded streaming readers. */
enum LogCompression: string {
	case Bzip2 = 'bzip2';
	case Gzip = 'gzip';
	case Xz = 'xz';
	case Zstd = 'zstd';
	case Plain = 'none';

	public function flag(): string {
		return match ($this) { self::Bzip2=>'J', self::Gzip=>'Z', self::Xz=>'X', self::Zstd=>'Y', self::Plain=>'' };
	}

	public function extension(): string {
		return match ($this) { self::Bzip2=>'.bz2', self::Gzip=>'.gz', self::Xz=>'.xz', self::Zstd=>'.zst', self::Plain=>'' };
	}

	public function signature(): string {
		return match ($this) { self::Bzip2=>'BZh', self::Gzip=>"\x1f\x8b", self::Xz=>"\xfd7zXZ\x00", self::Zstd=>"\x28\xb5\x2f\xfd", self::Plain=>'' };
	}

	public function decoder(): array {
		return match ($this) {
			self::Bzip2 => ['/usr/bin/bzip2','-dc'], self::Gzip => ['/usr/bin/gzip','-dc'],
			self::Xz => ['/usr/bin/xz','--format=xz','--memlimit-decompress=32MiB','-dc'],
			self::Zstd => ['/usr/bin/zstd','-M32MB','-qdc'],
			self::Plain => throw new \LogicException('An uncompressed archive has no decoder.'),
		};
	}
}
