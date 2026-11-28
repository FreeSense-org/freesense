<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use FreeSense\Config\PrivateFile;
use JsonException;

/**
 * Remembers which set of effective tunables was last applied (by boot or by an Apply) and which of them the kernel refused.
 * The "changes are waiting" notice is derived from it: the saved configuration hashes to something else than the applied set.
 */
final readonly class AppliedTunables {
	public const string FILE = 'sysctl-applied.json';
	private const int LIMIT = 65536;

	public function __construct(private string $directory) {}

	/** @return array{revision:string,failures:list<array{name:string,message:string}>}|null */
	public function read(): ?array {
		$path = $this->directory . '/' . self::FILE;
		$text = is_file($path) ? file_get_contents($path, length: self::LIMIT + 1) : false;
		if ($text === false || strlen($text) > self::LIMIT) {
			return null;
		}
		try {
			$data = json_decode($text, true, 8, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			return null;
		}
		if (!is_array($data) || !is_string($data['revision'] ?? null) || !is_array($data['failures'] ?? null)) {
			return null;
		}
		$failures = [];
		foreach ($data['failures'] as $failure) {
			if (is_array($failure) && is_string($failure['name'] ?? null) && is_string($failure['message'] ?? null)) {
				$failures[] = ['name' => $failure['name'], 'message' => $failure['message']];
			}
		}
		return ['revision' => $data['revision'], 'failures' => $failures];
	}

	/** @param list<ApplyOutcome> $outcomes */
	public function record(string $revision, array $outcomes): void {
		$failures = [];
		foreach ($outcomes as $outcome) {
			if ($outcome->failed()) {
				$failures[] = ['name' => $outcome->name, 'message' => $outcome->message];
			}
		}
		PrivateFile::replace($this->directory . '/' . self::FILE, json_encode(['revision' => $revision, 'failures' => $failures], JSON_THROW_ON_ERROR) . "\n");
	}
}
