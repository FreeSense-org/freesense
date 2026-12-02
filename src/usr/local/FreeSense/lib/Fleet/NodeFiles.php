<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use FreeSense\Config\PrivateFile;
use RuntimeException;
use FreeSense\Validation\TextFormat;

final readonly class NodeFiles {
	public string $directory;
	public string $pending;
	public string $seed;

	public function __construct(string $configDir) {
		$this->directory = dirname($configDir) . '/fleet';
		$this->pending = $this->directory . '/enrollment.json';
		$this->seed = $this->directory . '/seed.json';
	}

	public function read(string $path): ?string {
		if (!file_exists($path) && !is_link($path)) return null;
		clearstatcache(true, $path);
		$info = lstat($path);
		if (realpath($path) !== $path || $info === false || $info['mode'] !== 0100600 || $info['uid'] !== 0 || $info['gid'] !== 0
			|| $info['nlink'] !== 1 || $info['size'] < 1 || $info['size'] > 65536 || realpath($this->directory) !== $this->directory
			|| fileowner($this->directory) !== 0 || (fileperms($this->directory) & 07777) !== 0700) {
			throw new RuntimeException('Fleet enrollment requires private root-owned files.');
		}
		$bytes = file_get_contents($path, length: 65537);
		if (!is_string($bytes) || strlen($bytes) !== $info['size']) throw new RuntimeException('The private Fleet file changed.');
		return $bytes;
	}

	public function write(#[\SensitiveParameter] array $state): void {
		PrivateFile::replace($this->pending, json_encode($state, JSON_THROW_ON_ERROR));
	}

	/** Create the private directory if needed and replace the staged Factory seed. */
	public function stage(#[\SensitiveParameter] string $seed): void {
		if (!is_dir($this->directory) && !mkdir($this->directory, 0700) && !is_dir($this->directory)) throw new RuntimeException('Could not create the private Fleet directory.');
		PrivateFile::replace($this->seed, $seed);
	}

	public function journal(): ?array {
		$raw = $this->read($this->pending);
		if ($raw === null) return null;
		$p = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
		if (!is_array($p) || !in_array($p['role'] ?? 'monitor',['monitor','managed'],true) || ($p['version'] ?? null) !== 1 || !in_array($p['stage'] ?? null, ['awaiting approval','completing'], true)
			|| !preg_match('/\A[a-f0-9]{64}\z/', $p['digest'] ?? '') || !preg_match('/\A[0-9]{6}\z/', $p['code'] ?? '')
			|| !preg_match('/\A[a-f0-9]{12}\z/', $p['id'] ?? '') || !preg_match('/\Ae-[a-z0-9]{16,40}\z/', $p['eid'] ?? '')
			|| !is_int($p['started'] ?? null) || !TextFormat::Key32->accepts($p['material'] ?? '')
			|| !TextFormat::Key32->accepts($p['key'] ?? '') || !TextFormat::Key32->accepts($p['controller_key'] ?? '')
			|| !preg_match('/\A[a-f0-9]{64}\z/', $p['fingerprint'] ?? '') || !TextFormat::Ipv4->accepts($p['lan'] ?? '')
			|| ($p['stage'] === 'completing' && !preg_match('/\A[A-Za-z0-9_-]{43}\z/', $p['secret'] ?? ''))) throw new RuntimeException('Invalid private Fleet enrollment journal.');
		return $p;
	}

	public function identity(): ?array {
		$bytes = $this->read($this->directory . '/identity.json');
		if ($bytes === null) return null;
		$row = json_decode($bytes,true,8,JSON_THROW_ON_ERROR);
		if (!is_array($row) || !in_array($row['membership']['role'] ?? 'monitor',['monitor','managed'],true) || ($row['version'] ?? null) !== 1 || !preg_match('/\A[a-f0-9]{12}\z/', $row['key_id'] ?? '')
			|| !TextFormat::Key32->accepts($row['local_private_key'] ?? '') || !TextFormat::Key32->accepts($row['membership']['controller_key'] ?? '')
			|| !preg_match('/\A[a-f0-9]{64}\z/', $row['controller_fingerprint'] ?? '') || !preg_match('/\A[a-f0-9]{64}\z/', $row['local_fingerprint'] ?? '')
			|| !preg_match('/\A[a-f0-9]{64}\z/', $row['verifier'] ?? '') || !preg_match('/\Anode-[a-f0-9]{16}\z/', $row['membership']['node'] ?? '')) {
			throw new RuntimeException('Invalid private Fleet identity.');
		}
		return $row;
	}

	public function managedBinding(\DOMDocument $doc): ?string {
		$member = MonitorAccess::membership($doc);
		$identity = $this->identity();
		if ($member === null || $identity === null || ($identity['retiring'] ?? false)
			|| $member['public']['role'] !== 'managed' || ($identity['membership']['role'] ?? 'monitor') !== 'managed'
			|| $member['id'] !== $identity['key_id'] || $member['public']['node'] !== $identity['membership']['node']) return null;
		MonitorAccess::requireCredential($doc,$member['id'],$identity['verifier']);
		return hash('sha256',implode("\n",[$member['id'],$member['public']['node'],$identity['controller_fingerprint'],$identity['membership']['controller_key']]));
	}

	public function remove(string $path): void {
		if ($this->read($path) === null) return;
		if (!unlink($path)) throw new RuntimeException('Could not remove the private Fleet file.');
		$dir = fopen($this->directory, 'r');
		try {
			if (!$dir || !fsync($dir)) throw new RuntimeException('Could not confirm private Fleet file removal.');
		} finally {
			if (is_resource($dir)) fclose($dir);
		}
	}

	public function finish(string $digest): void {
		$bytes = $this->read($this->seed);
		if ($bytes !== null) {
			if (!hash_equals($digest, hash('sha256',$bytes))) throw new RuntimeException('A different Factory seed is staged.');
			$this->remove($this->seed);
		}
		$this->remove($this->pending);
	}
}
