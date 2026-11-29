<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use FreeSense\System\AtomicTextFile;
use RuntimeException;

/**
 * The outcome of the last test and the last synchronization, kept beside the configuration (not in it, so a status
 * update never changes the settings revision). It holds times, section names, sizes, fixed messages, the per-section
 * receipt, a digest of what was sent and the peer certificate fingerprint; never a password, a session key or text taken
 * from the peer other than the bounded receipt messages.
 */
final readonly class HaSyncStatus {
	public const string DEFAULT_PATH = '/var/db/freesense/ha-sync-status.json';

	public function __construct(private string $path = self::DEFAULT_PATH, private AtomicTextFile $file = new AtomicTextFile()) {}

	/** @return array{test:array<string,mixed>|null,sync:array<string,mixed>|null,lastSuccess:int|null,fingerprint:string} */
	public function read(): array {
		$text = $this->file->read($this->path);
		$data = $text === null ? null : json_decode($text, true, 8);
		$data = is_array($data) ? $data : [];
		$record = static fn(mixed $value): ?array => is_array($value) && is_int($value['at'] ?? null) && is_bool($value['ok'] ?? null)
			&& is_string($value['message'] ?? null) ? $value : null;
		return ['test' => $record($data['test'] ?? null), 'sync' => $record($data['sync'] ?? null),
			'lastSuccess' => is_int($data['lastSuccess'] ?? null) ? $data['lastSuccess'] : null,
			'fingerprint' => is_string($data['fingerprint'] ?? null) && preg_match('/\A[0-9a-f]{64}\z/', $data['fingerprint']) === 1 ? $data['fingerprint'] : ''];
	}

	/**
	 * @param 'test'|'sync' $kind
	 * @param list<string> $sections the switches that were sent
	 * @param array<string,mixed> $details `results` per section, the payload `digest`, `delivered`, the failure `reason`
	 */
	public function record(string $kind, int $time, bool $ok, string $message, string $fingerprint = '', array $sections = [], int $bytes = 0, string $trust = '',
		array $details = []): void {
		$state = $this->read();
		$state[$kind] = ['at' => $time, 'ok' => $ok, 'message' => substr($message, 0, 300), 'sections' => $sections, 'bytes' => $bytes, 'trust' => $trust] + $details;
		if ($ok && $kind === 'sync') {
			$state['lastSuccess'] = $time;
		}
		if ($fingerprint !== '') {
			$state['fingerprint'] = $fingerprint;
		}
		try {
			$this->file->write($this->path, json_encode($state, JSON_THROW_ON_ERROR), 0600);
		} catch (RuntimeException) {
			// The status is informational: a read-only disk must not turn a successful sync into an error.
		}
	}
}
