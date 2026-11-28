<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Live;

use Closure;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/** One ticket policy for the process-owned LAN grants and locked, shared loopback grants. */
final class StatusTickets
{
	private readonly Closure $clock;
	private ?array $memory = null;

	public function __construct(private readonly ?string $directory, ?Closure $clock = null)
	{
		$this->clock = $clock ?? time(...);
		if ($directory === null) {
			$this->memory = [];
			return;
		}
		$tmp = tmpfile();
		if ($tmp === false) {
			throw new RuntimeException('Cannot determine the live service account.');
		}
		try {
			$owner = fstat($tmp)['uid'];
		} finally {
			fclose($tmp);
		}
		if (!str_starts_with($directory, '/') || realpath($directory) !== $directory || !is_dir($directory)
			|| (fileperms($directory) & 0777) !== 0700 || fileowner($directory) !== $owner) {
			throw new RuntimeException('Live tickets need a private directory owned by the service account.');
		}
	}

	public static function memory(?Closure $clock = null): self {
		return new self(null, $clock);
	}

	public static function validOrigin(string $origin): bool
	{
		if (!preg_match('~^http://(?:127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?$~D', $origin, $match)) {
			return false;
		}
		return !isset($match[1]) || (int)$match[1] <= 65535;
	}

	public function issue(ApiIdentity $identity, string|StatusTicketContext $origin): string
	{
		$origin = $this->contextKey($origin);
		if ($origin === null || !$identity->allows(ApiPermission::Interfaces)) {
			throw new RuntimeException('Interface status permission and a trusted browser origin are required.');
		}
		$token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
		$this->change(static function (array &$tickets, int $now) use ($token, $origin, $identity): void {
			if (count($tickets) >= 128) {
				throw new RuntimeException('Too many live connection requests.');
			}
			$tickets[hash('sha256', $token)] = ['until' => $now + 30, 'origin' => $origin, 'binding' => $identity->credentialBinding()];
		});
		return $token;
	}

	public function redeem(string $token, string|StatusTicketContext $origin): ?string
	{
		$origin = $this->contextKey($origin);
		if (!preg_match('/^[A-Za-z0-9_-]{43}$/D', $token) || $origin === null) {
			return null;
		}
		return $this->change(static function (array &$tickets) use ($token, $origin): ?string {
			$key = hash('sha256', $token);
			$entry = $tickets[$key] ?? null;
			if ($entry === null || $entry['origin'] !== $origin) {
				return null;
			}
			unset($tickets[$key]);
			return $entry['binding'];
		});
	}

	private function contextKey(string|StatusTicketContext $origin): string|array|null {
		if ($origin instanceof StatusTicketContext) {
			return $this->memory === null ? null : get_object_vars($origin);
		}
		return self::validOrigin($origin) ? $origin : null;
	}

	private function change(Closure $edit): mixed
	{
		if ($this->memory !== null) {
			$this->prune($this->memory, $now = ($this->clock)());
			return $edit($this->memory, $now);
		}
		$path = $this->directory . '/status-tickets.json';
		$lockPath = $this->directory . '/status-tickets.lock';
		foreach ([$lockPath, $path] as $file) {
			$info = @lstat($file);
			if ($info !== false && (($info['mode'] & 0170000) !== 0100000 || $info['nlink'] !== 1
				|| $info['uid'] !== fileowner($this->directory))) {
				throw new RuntimeException('Invalid live storage.');
			}
		}
		$lock = fopen($lockPath, 'c+b');
		if ($lock === false) {
			throw new RuntimeException('Cannot open live storage.');
		}
		try {
			if (!chmod($lockPath, 0600) || !flock($lock, LOCK_EX)) {
				throw new RuntimeException('Cannot lock live storage.');
			}
			$tickets = [];
			if (file_exists($path)) {
				$raw = file_get_contents($path, length: 65537);
				if ($raw === false || strlen($raw) > 65536) {
					throw new RuntimeException('Invalid live storage.');
				}
				$tickets = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
				if (!is_array($tickets)) {
					throw new RuntimeException('Invalid live storage.');
				}
			}
			$before = $tickets;
			$now = ($this->clock)();
			$this->prune($tickets, $now);
			$result = $edit($tickets, $now);
			if ($tickets !== $before) {
				PrivateFile::replace($path, json_encode($tickets, JSON_THROW_ON_ERROR));
			}
			return $result;
		} finally {
			fclose($lock);
		}
	}

	private function prune(array &$tickets, int $now): void {
		$tickets = array_filter($tickets, static fn(array $entry): bool => $entry['until'] > $now && $entry['until'] - 30 <= $now);
	}
}
