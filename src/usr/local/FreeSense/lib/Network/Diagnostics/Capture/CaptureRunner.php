<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics\Capture;

use RuntimeException;
use Throwable;

/**
 * The capture worker: runs the requested tcpdump argument vector (no shell), writes only complete records to the capture
 * file, and ends it at the packet count, the duration or the file size limit, or when a stop is requested. While running it
 * keeps the newest records in a small tail file for the live view.
 */
final readonly class CaptureRunner {
	public const int TAIL_PACKETS = 200;
	public const int TAIL_BYTES = 262144;

	public function __construct(private CaptureStore $store) {}

	public function run(): void {
		$this->store->asWorker(function (): bool {
			$request = $this->store->read('request.json');
			if ($request === null || !is_array($request['argv'] ?? null)) throw new RuntimeException('There is no capture request.');
			$this->store->remove('request.json', CaptureStore::CAPTURE, CaptureStore::TAIL, 'errors');
			$status = $request['capture'] + ['started' => time(), 'stopped' => null, 'packets' => 0, 'bytes' => 0, 'reason' => '', 'error' => ''];
			$this->store->write('status.json', $status);
			try {
				$status = $this->capture(array_values(array_map(strval(...), $request['argv'])), $status);
			} catch (Throwable $failure) {
				$status = ['reason' => 'failed', 'error' => $failure->getMessage()] + $status;
			}
			$this->store->write('status.json', ['stopped' => time()] + $status);
			$this->store->remove('stop', CaptureStore::TAIL, 'errors');
			return true;
		});
	}

	private function capture(array $argv, array $status): array {
		$file = fopen($this->store->path(CaptureStore::CAPTURE), 'wb');
		if ($file === false || !chmod($this->store->path(CaptureStore::CAPTURE), 0600)) throw new RuntimeException('Cannot create the capture file.');
		$process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $this->store->path('errors'), 'w']], $pipes);
		if ($process === false) throw new RuntimeException('Cannot start the packet capture.');
		stream_set_blocking($pipes[1], false);
		$stream = new PcapStream();
		$tail = [];
		$tailBytes = 0;
		$reason = '';
		$deadline = hrtime(true) + (int)$status['maxSeconds'] * 1_000_000_000;
		$maxBytes = (int)$status['maxBytes'];
		$published = 0;
		$headerWritten = false;
		try {
			while (true) {
				$read = [$pipes[1]];
				$write = $except = null;
				if (@stream_select($read, $write, $except, 0, 200000) > 0) {
					$chunk = fread($pipes[1], 65536);
					if ($chunk === '' || $chunk === false) {
						if (feof($pipes[1])) break;
					} else {
						$records = $stream->push($chunk);
						if (!$headerWritten && $stream->header !== null) {
							fwrite($file, $stream->header);
							$status['bytes'] = 24;
							$headerWritten = true;
						}
						foreach ($records as $record) {
							if ($status['bytes'] + strlen($record) > $maxBytes) {
								$reason = 'size';
								break;
							}
							if (fwrite($file, $record) !== strlen($record)) throw new RuntimeException('The capture file could not be written.');
							$status['bytes'] += strlen($record);
							++$status['packets'];
							$tail[] = $record;
							$tailBytes += strlen($record);
							while (count($tail) > 1 && (count($tail) > self::TAIL_PACKETS || $tailBytes > self::TAIL_BYTES)) {
								$tailBytes -= strlen(array_shift($tail));
							}
						}
					}
				}
				if ($reason === '' && $this->store->stopRequested()) $reason = 'stopped';
				if ($reason === '' && hrtime(true) >= $deadline) $reason = 'duration';
				if ($reason !== '') break;
				if (hrtime(true) - $published >= 1_000_000_000) {
					$published = hrtime(true);
					fflush($file);
					if ($stream->header !== null) $this->store->writeBytes(CaptureStore::TAIL, $stream->header . implode('', $tail));
					$this->store->write('status.json', $status);
				}
			}
		} finally {
			fclose($pipes[1]);
			if (proc_get_status($process)['running']) proc_terminate($process);
			$exit = proc_close($process);
			fclose($file);
		}
		if ($reason === '') {
			$reason = $status['count'] > 0 && $status['packets'] >= $status['count'] ? 'count' : 'ended';
			if ($exit !== 0 && $status['packets'] === 0) {
				$errors = trim((string)@file_get_contents($this->store->path('errors'), length: 1024));
				return ['reason' => 'failed', 'error' => substr((string)preg_replace('/[^\x20-\x7e]+/', ' ', $errors), 0, 300)] + $status;
			}
		}
		return ['reason' => $reason] + $status;
	}
}
