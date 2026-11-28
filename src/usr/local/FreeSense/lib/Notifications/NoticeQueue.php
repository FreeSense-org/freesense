<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use Closure;
use JsonException;
use RuntimeException;

/**
 * A private spool directory of notices waiting for delivery. It holds the notice text and the channel names, never a
 * credential. An identical notice is held back for an hour, and the spool is bounded (oldest dropped first).
 */
final readonly class NoticeQueue {
	public const int REPEAT_SECONDS = 3600;
	public const int MAX_ENTRIES = 100;
	public const int MAX_AGE_SECONDS = 86400;

	/** @param Closure():int $clock */
	public function __construct(private string $directory, private Closure $clock) {}

	/**
	 * @param list<Channel> $channels
	 * @return bool false when the notice repeats the previous one within the hour, or no channel is given
	 */
	public function enqueue(Notice $notice, array $channels): bool {
		if ($channels === []) {
			return false;
		}
		return $this->locked(function () use ($notice, $channels): bool {
			$now = ($this->clock)();
			$last = $this->read('last.json');
			if (is_array($last) && ($last['fingerprint'] ?? null) === $notice->fingerprint() && is_int($last['time'] ?? null) && $now - $last['time'] < self::REPEAT_SECONDS) {
				return false;
			}
			$this->write('last.json', ['fingerprint' => $notice->fingerprint(), 'time' => $now]);
			$entries = $this->files();
			while (count($entries) >= self::MAX_ENTRIES) {
				@unlink($this->directory . '/' . array_shift($entries));
			}
			$id = sprintf('%010d', $now) . bin2hex(random_bytes(6));
			$this->write("n-$id.json", ['severity' => $notice->severity->value, 'subject' => $notice->subject, 'body' => $notice->body,
				'created' => $notice->createdAt, 'channels' => array_map(static fn(Channel $channel): string => $channel->value, $channels), 'attempts' => 0]);
			return true;
		});
	}

	/** @return list<QueuedNotice> oldest first; unreadable or expired entries are removed on the way */
	public function entries(): array {
		return $this->locked(function (): array {
			$result = [];
			$now = ($this->clock)();
			foreach ($this->files() as $file) {
				$data = $this->read($file);
				$severity = is_array($data) && is_string($data['severity'] ?? null) ? Severity::tryFrom($data['severity']) : null;
				$channels = [];
				foreach (is_array($data['channels'] ?? null) ? $data['channels'] : [] as $name) {
					$channel = is_string($name) ? Channel::tryFrom($name) : null;
					if ($channel !== null) $channels[] = $channel;
				}
				if ($severity === null || !is_string($data['subject'] ?? null) || !is_string($data['body'] ?? null) || !is_int($data['created'] ?? null)
					|| !is_int($data['attempts'] ?? null) || $channels === [] || $now - $data['created'] > self::MAX_AGE_SECONDS) {
					@unlink($this->directory . '/' . $file);
					continue;
				}
				$result[] = new QueuedNotice(substr($file, 2, -5), Notice::create($severity, $data['subject'], $data['body'], $data['created']), $channels, $data['attempts']);
			}
			return $result;
		});
	}

	/** Remove an entry, or keep it for later with the channels that are still owed and one more attempt. */
	public function settle(QueuedNotice $entry, array $remaining): void {
		$this->locked(function () use ($entry, $remaining): null {
			$file = 'n-' . $entry->id . '.json';
			if ($remaining === []) {
				@unlink($this->directory . '/' . $file);
				return null;
			}
			$this->write($file, ['severity' => $entry->notice->severity->value, 'subject' => $entry->notice->subject, 'body' => $entry->notice->body,
				'created' => $entry->notice->createdAt, 'channels' => array_map(static fn(Channel $channel): string => $channel->value, $remaining),
				'attempts' => $entry->attempts + 1]);
			return null;
		});
	}

	/** @return list<string> entry file names, oldest first */
	private function files(): array {
		$names = array_filter(scandir($this->directory) ?: [], static fn(string $name): bool => preg_match('/\An-[0-9]{10}[a-f0-9]{12}\.json\z/', $name) === 1);
		sort($names, SORT_STRING);
		return array_values($names);
	}

	private function read(string $file): mixed {
		$text = @file_get_contents($this->directory . '/' . $file, false, null, 0, 65536);
		if ($text === false) {
			return null;
		}
		try {
			return json_decode($text, true, 4, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			return null;
		}
	}

	private function write(string $file, array $data): void {
		$temporary = $this->directory . '/.tmp-' . bin2hex(random_bytes(6));
		if (file_put_contents($temporary, json_encode($data, JSON_THROW_ON_ERROR), LOCK_EX) === false || !chmod($temporary, 0600)
			|| !rename($temporary, $this->directory . '/' . $file)) {
			@unlink($temporary);
			throw new RuntimeException('Cannot write the notice queue.');
		}
	}

	private function locked(Closure $operation): mixed {
		if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
			throw new RuntimeException('Cannot create the notice queue directory.');
		}
		$lock = fopen($this->directory . '/queue.lock', 'ce');
		if ($lock === false || !flock($lock, LOCK_EX)) {
			throw new RuntimeException('Cannot lock the notice queue.');
		}
		try {
			return $operation();
		} finally {
			flock($lock, LOCK_UN);
			fclose($lock);
		}
	}
}
