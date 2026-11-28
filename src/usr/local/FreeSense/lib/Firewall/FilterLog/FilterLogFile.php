<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use RuntimeException;

/** Keep the verified inode open until the entire current/rotated log snapshot has been checked. */
final readonly class FilterLogFile {
	private function __construct(private string $path, private mixed $handle, private array $identity) {}

	public static function stat(string $path): array|false {
		clearstatcache(true, $path);
		return @lstat($path);
	}

	private static function matches(array|false $stat, array $identity): bool {
		return $stat !== false && $stat['dev'] === $identity['dev'] && $stat['ino'] === $identity['ino']
			&& ($stat['mode'] & 0177777) === 0100600 && $stat['uid'] === 0 && $stat['gid'] === 0 && $stat['nlink'] === 1;
	}

	public static function open(string $path, ?array $approved = null): self {
		$stat = self::stat($path);
		if ($stat === false || !self::matches($stat, $approved ?? $stat)) throw new RuntimeException('The private log is unavailable.');
		$file = @fopen($path, 'rb');
		if ($file === false) throw new RuntimeException('The private firewall log could not be opened.');
		$opened = fstat($file);
		if (!self::matches($opened, $stat)) throw new RuntimeException('The firewall log changed while opening it. Refresh to try again.');
		return new self($path, $file, $opened);
	}

	public function verify(bool $allowAppend): void {
		$stat = self::stat($this->path);
		if (self::matches($stat, $this->identity)) {
			if ($allowAppend && $stat['size'] > $this->identity['size']) return;
			if ($stat['size'] === $this->identity['size'] && $stat['mtime'] === $this->identity['mtime'] && $stat['ctime'] === $this->identity['ctime']) return;
		}
		throw new RuntimeException('The firewall log rotated or was changed. Refresh to try again.');
	}

	/** Return the checked suffix and the position of its first byte at the observed input size. */
	public function tail(int $limit): array {
		$size = $this->identity['size'];
		$start = max(0, $size - $limit);
		if (fseek($this->handle, $start) !== 0 || ($data = stream_get_contents($this->handle, $size - $start)) === false || strlen($data) !== $size - $start) {
			throw new RuntimeException('The firewall log changed or could not be read. Refresh to try again.');
		}
		return [$data, $start];
	}

	/** Only complete verified decompressor output is usable in reverse order. Refuse a partial decode. */
	public function expand(int $remaining, int $deadline, LogCompression $codec = LogCompression::Bzip2): array {
		if (hrtime(true) >= $deadline) return ['', 'time'];
		if ($remaining === 0 || $this->identity['size'] > FilterLogSummary::MAX_BYTES) return ['', 'bytes'];
		$signature = $codec->signature();
		if ($signature === '' || !rewind($this->handle) || fread($this->handle,strlen($signature)) !== $signature || !rewind($this->handle)) {
			throw new RuntimeException('The archive does not match its recorded compression format.');
		}
		$process = proc_open($codec->decoder(), [0=>$this->handle,1=>['pipe','w'],2=>['pipe','w']], $pipes, null, ['LC_ALL'=>'C']);
		if (!is_resource($process)) throw new RuntimeException('Firewall log decompression is unavailable.');
		$data = '';
		$reason = null;
		$completed = false;
		try {
			foreach ($pipes as $pipe) if (!stream_set_blocking($pipe, false)) throw new RuntimeException('The firewall log archive could not be read.');
			while ($pipes) {
				$microseconds = intdiv($deadline - hrtime(true), 1000);
				if ($microseconds <= 0) { $reason = 'time'; break; }
				$read = $pipes;
				$write = $error = null;
				$ready = stream_select($read, $write, $error, intdiv($microseconds, 1000000), $microseconds % 1000000);
				if ($ready === false) throw new RuntimeException('The firewall log archive could not be read.');
				foreach ($read as $n=>$pipe) {
					$chunk = fread($pipe, 32768);
					if ($chunk === false || ($n === 2 && $chunk !== '')) throw new RuntimeException('The firewall log archive is invalid.');
					if (strlen($data) + strlen($chunk) > $remaining) { $reason = 'bytes'; break 2; }
					$data .= $chunk;
					if (feof($pipe)) { fclose($pipe); unset($pipes[$n]); }
				}
			}
			$completed = $reason === null;
		} finally {
			if (!$completed) proc_terminate($process, 9);
			foreach ($pipes as $pipe) fclose($pipe);
			$exit = proc_close($process);
		}
		if ($completed && $exit !== 0) throw new RuntimeException('The firewall log archive is invalid or its reader is unavailable.');
		return [$completed ? $data : '', $reason];
	}
}
