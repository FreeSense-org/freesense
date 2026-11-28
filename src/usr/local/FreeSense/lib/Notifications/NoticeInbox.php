<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use Closure;
use JsonException;
use RuntimeException;

/**
 * The notices an administrator sees in the web interface (the bell). One private JSON file per notice in a persistent
 * directory, so a notice survives a reboot. The same notice repeated within an hour is folded into a count. The inbox is
 * bounded by count and age. Text is stored as plain text; the browser only ever renders it as text.
 */
final readonly class NoticeInbox {
	public const int MAX_ENTRIES = 200;
	public const int MAX_AGE_SECONDS = 2592000;
	public const int FOLD_SECONDS = 3600;
	public const string DEFAULT_DIRECTORY = '/var/db/freesense/notices';
	public const string ID_PATTERN = '/\A[0-9]{10}[a-f0-9]{12}\z/';
	private const int READ_BYTES = 65536;

	/** @param Closure():int $clock */
	public function __construct(private string $directory, private Closure $clock) {}

	public static function standard(): self {
		return new self(getenv('FREESENSE_NOTICE_DIR') ?: self::DEFAULT_DIRECTORY, static fn(): int => time());
	}

	/** @return array<string,mixed> the stored record: a fresh one, or the earlier identical one with its count raised */
	public function add(Notice $notice): array {
		return $this->locked(function () use ($notice): array {
			$now = ($this->clock)();
			$records = $this->records($now);
			foreach ($records as $file => $record) {
				if ($record['severity'] === $notice->severity->value && $record['source'] === $notice->source
					&& $record['subject'] === $notice->subject && $record['body'] === $notice->body && $now - $record['last'] < self::FOLD_SECONDS) {
					$record['count']++;
					$record['last'] = $now;
					$record['read'] = false;
					$this->write($file, $record);
					return $record;
				}
			}
			uasort($records, static fn(array $a, array $b): int => [$a['last'], $a['id']] <=> [$b['last'], $b['id']]);
			$files = array_keys($records);
			while (count($files) >= self::MAX_ENTRIES) {
				@unlink($this->directory . '/' . array_shift($files));
			}
			$id = sprintf('%010d', max(0, $now)) . bin2hex(random_bytes(6));
			// Ids only ever grow, so notices raised within the same second keep their order.
			$newest = $records === [] ? '' : max(array_column($records, 'id'));
			if (strcmp($id, $newest) <= 0) {
				$id = substr($newest, 0, 10) . sprintf('%012x', (hexdec(substr($newest, 10)) + 1) & 0xFFFFFFFFFFFF);
			}
			$record = ['id' => $id, 'severity' => $notice->severity->value, 'source' => $notice->source, 'subject' => $notice->subject,
				'body' => $notice->body, 'url' => $notice->url, 'created' => $now, 'last' => $now, 'count' => 1, 'read' => false];
			$this->write("n-$id.json", $record);
			return $record;
		});
	}

	/** @return list<array<string,mixed>> newest first */
	public function list(): array {
		return $this->locked(function (): array {
			$records = array_values($this->records(($this->clock)()));
			usort($records, static fn(array $a, array $b): int => [$b['last'], $b['id']] <=> [$a['last'], $a['id']]);
			return $records;
		});
	}

	/** @return array{unread:int,total:int,highest:?string} highest is the most serious severity among the unread notices */
	public function counts(): array {
		$unread = 0;
		$highest = null;
		$rank = array_flip(array_column(Severity::cases(), 'value'));
		$list = $this->list();
		foreach ($list as $record) {
			if ($record['read']) continue;
			$unread++;
			if ($highest === null || $rank[$record['severity']] > $rank[$highest]) $highest = $record['severity'];
		}
		return ['unread' => $unread, 'total' => count($list), 'highest' => $highest];
	}

	/** @return int the notices changed; null id marks every notice read */
	public function markRead(?string $id = null): int {
		return $this->locked(function () use ($id): int {
			$changed = 0;
			foreach ($this->records(($this->clock)()) as $file => $record) {
				if (($id !== null && $record['id'] !== $id) || $record['read']) continue;
				$record['read'] = true;
				$this->write($file, $record);
				$changed++;
			}
			return $changed;
		});
	}

	public function has(string $id): bool {
		return preg_match(self::ID_PATTERN, $id) === 1 && array_any($this->list(), static fn(array $record): bool => $record['id'] === $id);
	}

	/** @return bool false when no such notice exists */
	public function dismiss(string $id): bool {
		if (preg_match(self::ID_PATTERN, $id) !== 1) return false;
		return $this->locked(function () use ($id): bool {
			$this->records(($this->clock)());
			$file = $this->directory . "/n-$id.json";
			return is_file($file) && @unlink($file);
		});
	}

	/** @return int the notices removed */
	public function clear(): int {
		return $this->locked(function (): int {
			$removed = 0;
			foreach (array_keys($this->records(($this->clock)())) as $file) {
				if (@unlink($this->directory . '/' . $file)) $removed++;
			}
			return $removed;
		});
	}

	/** @return array<string,array<string,mixed>> valid records by file name; unreadable, malformed and expired files are removed */
	private function records(int $now): array {
		$result = [];
		foreach (array_filter(scandir($this->directory) ?: [], static fn(string $name): bool => preg_match('/\An-[0-9]{10}[a-f0-9]{12}\.json\z/', $name) === 1) as $file) {
			$record = $this->read($file);
			if ($record === null || $now - $record['last'] > self::MAX_AGE_SECONDS) {
				@unlink($this->directory . '/' . $file);
				continue;
			}
			$result[$file] = $record;
		}
		return $result;
	}

	private function read(string $file): ?array {
		$text = @file_get_contents($this->directory . '/' . $file, false, null, 0, self::READ_BYTES);
		if ($text === false) return null;
		try {
			$data = json_decode($text, true, 4, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			return null;
		}
		if (!is_array($data) || !is_string($data['id'] ?? null) || "n-{$data['id']}.json" !== $file || !is_string($data['severity'] ?? null)
			|| Severity::tryFrom($data['severity']) === null || !is_string($data['source'] ?? null) || !is_string($data['subject'] ?? null)
			|| !is_string($data['body'] ?? null) || !is_string($data['url'] ?? null) || !is_int($data['created'] ?? null)
			|| !is_int($data['last'] ?? null) || !is_int($data['count'] ?? null) || $data['count'] < 1 || !is_bool($data['read'] ?? null)) {
			return null;
		}
		// Re-run the cleaning rules so a file edited on disk cannot put anything unexpected in front of the browser.
		$clean = Notice::create(Severity::from($data['severity']), $data['subject'], $data['body'], $data['created'], $data['source'], $data['url']);
		return ['id' => $data['id'], 'severity' => $data['severity'], 'source' => $clean->source, 'subject' => $clean->subject, 'body' => $clean->body,
			'url' => $clean->url, 'created' => $data['created'], 'last' => $data['last'], 'count' => $data['count'], 'read' => $data['read']];
	}

	private function write(string $file, array $record): void {
		$temporary = $this->directory . '/.tmp-' . bin2hex(random_bytes(6));
		if (file_put_contents($temporary, json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX) === false
			|| !chmod($temporary, 0600) || !rename($temporary, $this->directory . '/' . $file)) {
			@unlink($temporary);
			throw new RuntimeException('Cannot write the notice inbox.');
		}
	}

	private function locked(Closure $operation): mixed {
		if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
			throw new RuntimeException('Cannot create the notice inbox directory.');
		}
		$lock = fopen($this->directory . '/inbox.lock', 'ce');
		if ($lock === false || !flock($lock, LOCK_EX)) {
			throw new RuntimeException('Cannot lock the notice inbox.');
		}
		try {
			return $operation();
		} finally {
			flock($lock, LOCK_UN);
			fclose($lock);
		}
	}
}
