<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DOMDocument;
use DomainException;
use FreeSense\Config\PrivateFile;
use InvalidArgumentException;
use RuntimeException;

/**
 * Opaque, quota-bound copies of a Fleet controller's state. Every item is sealed with the controller's master key, so
 * the firewall holding it cannot read it. Local consent, bound to the managed enrollment, enables storage.
 */
final class NodeReplicaVault {
	public const int QUOTA = 67108864;
	public const int CHUNK = 4096;
	public const int MAX_ITEM = 4194304;
	public const int MAX_ITEMS = 400;
	private const string ID = '~\A(?:cfg\.[a-f0-9]{32}|ctl\.self\.[0-9]{1,10}|ctl\.recovery)\z~';

	private string $directory;

	public function __construct(private readonly NodeFiles $files, private readonly int $quota = self::QUOTA) {
		$this->directory = $files->directory . '/replicas';
	}

	public static function enabled(NodeFiles $files, DOMDocument $doc): bool {
		$consent = $files->read($files->directory . '/replica-consent');
		return $consent !== null && hash_equals($consent, $files->managedBinding($doc) ?? '');
	}

	public static function enable(NodeFiles $files, DOMDocument $doc): void {
		$binding = $files->managedBinding($doc) ?? throw new InvalidArgumentException('Controller copies require the current managed Fleet enrollment.');
		PrivateFile::replace($files->directory . '/replica-consent', $binding);
	}

	public static function disable(NodeFiles $files): void {
		$files->remove($files->directory . '/replica-consent');
	}

	public static function validId(string $id): bool {
		return preg_match(self::ID, $id) === 1;
	}

	private function prepare(): void {
		if (!is_dir($this->directory) && !mkdir($this->directory, 0700) && !is_dir($this->directory)) throw new RuntimeException('Could not create the controller copy store.');
	}

	private function manifest(): array {
		$raw = PrivateFile::read($this->directory . '/manifest.json', 131072);
		if ($raw === null) return [];
		$rows = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
		if (!is_array($rows)) throw new RuntimeException('Invalid controller copy manifest.');
		foreach ($rows as $id => $row) {
			if (!is_string($id) || !self::validId($id) || !is_int($row['bytes'] ?? null) || !preg_match('/\A[a-f0-9]{64}\z/', $row['sha256'] ?? '')) throw new RuntimeException('Invalid controller copy manifest.');
		}
		return $rows;
	}

	private function save(array $rows): void {
		ksort($rows, SORT_STRING);
		PrivateFile::replace($this->directory . '/manifest.json', json_encode($rows, JSON_THROW_ON_ERROR));
	}

	private static function used(array $rows): int {
		return array_sum(array_column($rows, 'bytes'));
	}

	/** @return array{items:array<string,array{bytes:int,sha256:string}>,used:int,quota:int} */
	public function list(): array {
		$rows = is_dir($this->directory) ? $this->manifest() : [];
		return ['items' => $rows === [] ? new \stdClass() : $rows, 'used' => self::used($rows), 'quota' => $this->quota];
	}

	private function staged(): ?array {
		$raw = PrivateFile::read($this->directory . '/incoming.json', 4096);
		return $raw === null ? null : json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
	}

	private function discard(): void {
		foreach (['incoming.json', 'incoming.part'] as $name) if (is_file($this->directory . '/' . $name) && !unlink($this->directory . '/' . $name)) throw new RuntimeException('Could not discard the staged copy.');
	}

	/** One bounded operation of the upload protocol: begin, chunk, commit or delete. Chunks must arrive in order; a repeat is refused. */
	public function handle(array $body): array {
		$op = $body['op'] ?? null;
		$id = $body['id'] ?? null;
		if (!is_string($op) || !is_string($id) || !self::validId($id)) throw new InvalidArgumentException('Invalid controller copy request.');
		$this->prepare();
		return match ($op) {
			'begin' => $this->begin($id, $body),
			'chunk' => $this->chunk($id, $body),
			'commit' => $this->commit($id, $body),
			'delete' => $this->delete($id, $body),
			default => throw new InvalidArgumentException('Unknown controller copy operation.'),
		};
	}

	private static function exact(array $body, array $keys): void {
		$have = array_keys($body);
		sort($have);
		sort($keys);
		if ($have !== $keys) throw new InvalidArgumentException('Invalid controller copy request.');
	}

	private function begin(string $id, array $body): array {
		self::exact($body, ['op', 'id', 'bytes', 'sha256']);
		$bytes = $body['bytes'];
		$sha = $body['sha256'];
		if (!is_int($bytes) || $bytes < 1 || $bytes > self::MAX_ITEM || !is_string($sha) || !preg_match('/\A[a-f0-9]{64}\z/', $sha)) throw new InvalidArgumentException('Invalid controller copy size.');
		$rows = $this->manifest();
		if (isset($rows[$id]) && hash_equals($rows[$id]['sha256'], $sha)) return ['stored' => true, 'next' => 0];
		if (!isset($rows[$id]) && count($rows) >= self::MAX_ITEMS) throw new DomainException('The controller copy limit has been reached.');
		if (self::used($rows) - ($rows[$id]['bytes'] ?? 0) + $bytes > $this->quota) throw new DomainException('The controller copy quota is full.');
		$state = $this->staged();
		// The same copy is resumed where the last request stopped; anything else replaces the staged copy.
		if ($state !== null && $state['id'] === $id && $state['bytes'] === $bytes && hash_equals($state['sha256'], $sha)) return ['stored' => false, 'next' => $state['next']];
		$this->discard();
		PrivateFile::replace($this->directory . '/incoming.part', '');
		PrivateFile::replace($this->directory . '/incoming.json', json_encode(['id' => $id, 'bytes' => $bytes, 'sha256' => $sha, 'next' => 0, 'size' => 0], JSON_THROW_ON_ERROR));
		return ['stored' => false, 'next' => 0];
	}

	private function chunk(string $id, array $body): array {
		self::exact($body, ['op', 'id', 'index', 'data']);
		$state = $this->staged();
		if ($state === null || $state['id'] !== $id) throw new DomainException('No controller copy is being received.');
		$data = is_string($body['data']) ? base64_decode($body['data'], true) : false;
		if (!is_int($body['index']) || $body['index'] !== $state['next'] || $data === false || $data === '' || strlen($data) > self::CHUNK
			|| base64_encode($data) !== $body['data'] || $state['size'] + strlen($data) > $state['bytes']) throw new InvalidArgumentException('Invalid controller copy chunk.');
		// The part file is private to this directory; only its length is trusted, from the journal.
		$part = fopen($this->directory . '/incoming.part', 'cb');
		if (!$part || !flock($part, LOCK_EX) || !ftruncate($part, $state['size']) || fseek($part, $state['size']) !== 0 || fwrite($part, $data) !== strlen($data) || !fflush($part)) {
			throw new RuntimeException('Could not store the controller copy chunk.');
		}
		fclose($part);
		$state['next']++;
		$state['size'] += strlen($data);
		PrivateFile::replace($this->directory . '/incoming.json', json_encode($state, JSON_THROW_ON_ERROR));
		return ['next' => $state['next']];
	}

	private function commit(string $id, array $body): array {
		self::exact($body, ['op', 'id']);
		$state = $this->staged();
		if ($state === null || $state['id'] !== $id || $state['size'] !== $state['bytes']) throw new DomainException('The controller copy is incomplete.');
		$bytes = file_get_contents($this->directory . '/incoming.part', length: $state['bytes'] + 1);
		if (!is_string($bytes) || strlen($bytes) !== $state['bytes'] || !hash_equals($state['sha256'], hash('sha256', $bytes))) {
			$this->discard();
			throw new InvalidArgumentException('The controller copy failed verification.');
		}
		$rows = $this->manifest();
		if (self::used($rows) - ($rows[$id]['bytes'] ?? 0) + $state['bytes'] > $this->quota) throw new DomainException('The controller copy quota is full.');
		PrivateFile::replace($this->directory . '/' . $id . '.bin', $bytes);
		$rows[$id] = ['bytes' => $state['bytes'], 'sha256' => $state['sha256']];
		$this->save($rows);
		$this->discard();
		return ['stored' => true];
	}

	private function delete(string $id, array $body): array {
		self::exact($body, ['op', 'id']);
		$rows = $this->manifest();
		if (isset($rows[$id])) {
			unset($rows[$id]);
			$this->save($rows);
		}
		$path = $this->directory . '/' . $id . '.bin';
		if (is_file($path) && !unlink($path)) throw new RuntimeException('Could not remove the controller copy.');
		return ['stored' => false];
	}

	/** Write every held item as one recovery archive for a replacement controller. Returns the item count. */
	public function export(string $path): int {
		$rows = is_dir($this->directory) ? $this->manifest() : [];
		$items = [];
		foreach ($rows as $id => $row) {
			$bytes = PrivateFile::read($this->directory . '/' . $id . '.bin', self::MAX_ITEM) ?? throw new RuntimeException('A controller copy is missing.');
			if (strlen($bytes) !== $row['bytes'] || !hash_equals($row['sha256'], hash('sha256', $bytes))) throw new RuntimeException('A controller copy failed verification.');
			$items[$id] = ['sha256' => $row['sha256'], 'data' => base64_encode($bytes)];
		}
		PrivateFile::replace($path, json_encode(['format' => 'freesense-fleet-replicas-v1', 'items' => $items === [] ? new \stdClass() : $items], JSON_THROW_ON_ERROR));
		return count($items);
	}
}
