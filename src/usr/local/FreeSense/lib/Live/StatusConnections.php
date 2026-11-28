<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Live;

use Closure;
use RuntimeException;
use Throwable;

/** Bounded, nonblocking RFC 6455 connections on a supplied socket. Authorization and collection belong to the caller. */
final class StatusConnections
{
	private array $peers = [];

	public function __construct(private readonly Closure $opening, private readonly Closure $redeem,
		private readonly Closure $poll, private readonly ?Closure $release,
		private readonly int $interval = 1, private readonly int $lifetime = 300)
	{
		if ($interval < 1 || $interval > 10 || $lifetime < 1 || $lifetime > 300) {
			throw new RuntimeException('Invalid live polling interval or session lifetime.');
		}
	}

	public function run(mixed $listener): never
	{
		if (!is_resource($listener) || !stream_set_blocking($listener, false)) {
			throw new RuntimeException('A live listening socket is required.');
		}
		$nextSample = 0;
		while (true) {
			$tick = self::tick();
			foreach ($this->peers as $id => $peer) {
				if ($peer['deadline'] <= $tick) {
					if ($peer['binding'] !== null && !$peer['closing']) {
						$this->close($id, 1008);
					} else {
						$this->drop($id);
					}
				}
			}
			if ($tick >= $nextSample) {
				$this->publish(time());
				$nextSample = $tick + $this->interval;
			}
			$read = [$listener];
			$write = [];
			foreach ($this->peers as $peer) {
				if (!$peer['closing']) {
					$read[] = $peer['stream'];
				}
				if ($peer['out'] !== '') {
					$write[] = $peer['stream'];
				}
			}
			$except = null;
			if (@stream_select($read, $write, $except, 0, 200000) === false) {
				throw new RuntimeException('Cannot poll live connections.');
			}
			foreach ($read as $stream) {
				if ($stream === $listener) {
					$this->accept($listener);
				} elseif (isset($this->peers[(int)$stream])) {
					$this->read((int)$stream);
				}
			}
			foreach ($write as $stream) {
				$id = (int)$stream;
				if (!isset($this->peers[$id])) {
					continue;
				}
				$peer = &$this->peers[$id];
				$sent = @fwrite($stream, $peer['out']);
				if ($sent === false || $sent === 0) {
					$this->drop($id);
				} else {
					$peer['out'] = substr($peer['out'], $sent);
					if ($peer['closing'] && $peer['out'] === '') {
						$this->drop($id);
					}
				}
				unset($peer);
			}
		}
	}

	/** Timeouts and grant polling must continue across wall-clock adjustments. */
	private static function tick(): int
	{
		return intdiv(hrtime(true), 1_000_000_000);
	}

	private function accept(mixed $listener): void
	{
		$stream = @stream_socket_accept($listener, 0);
		if ($stream === false) {
			return;
		}
		if (count($this->peers) >= 16 || !stream_set_blocking($stream, false)) {
			fclose($stream);
			return;
		}
		$this->peers[(int)$stream] = ['stream' => $stream, 'in' => '', 'out' => '',
			'binding' => null, 'closing' => false, 'deadline' => self::tick() + 5,
			'types' => LiveSubscription::DEFAULT, 'denied' => []];
	}

	private function read(int $id): void
	{
		$peer = &$this->peers[$id];
		$chunk = @fread($peer['stream'], 8192);
		if ($chunk === false || ($chunk === '' && feof($peer['stream']))) {
			$this->drop($id);
			return;
		}
		$peer['in'] .= $chunk;
		if ($peer['binding'] === null) {
			$end = strpos($peer['in'], "\r\n\r\n");
			if ($end === false && strlen($peer['in']) <= 8192) {
				return;
			}
			[$code, $accept, $token, $source, $origin] = $end === false || $end > 8192 ? [400, '', '', '', '']
				: ($this->opening)(substr($peer['in'], 0, $end));
			if ($code === 101) {
				try {
					$binding = ($this->redeem)($token, $source, $origin);
					if (!is_string($binding) || $binding === '') {
						$code = 403;
					}
				} catch (Throwable) {
					$code = 503;
				}
			}
			if ($code !== 101) {
				$reason = match ($code) { 403 => 'Forbidden', 426 => 'Upgrade Required', 503 => 'Service Unavailable', default => 'Bad Request' };
				$version = $code === 426 ? "Sec-WebSocket-Version: 13\r\n" : '';
				$peer['out'] = "HTTP/1.1 $code $reason\r\n{$version}Connection: close\r\nContent-Length: 0\r\n\r\n";
				$peer['closing'] = true;
				$peer['deadline'] = self::tick() + 2;
				return;
			}
			$peer['binding'] = $binding;
			$peer['deadline'] = self::tick() + $this->lifetime;
			$peer['out'] = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
				. "Sec-WebSocket-Accept: $accept\r\nSec-WebSocket-Protocol: " . StatusWebSocket::PROTOCOL . "\r\n\r\n";
			$peer['in'] = substr($peer['in'], $end + 4);
		}
		while (($frame = StatusWebSocket::control($peer['in'])) !== null) {
			[$opcode, $data] = $frame;
			if ($opcode === 0) {
				continue;
			}
			if ($opcode === 1) {
				$types = LiveSubscription::parse($data);
				$reply = $types === null ? ['type' => 'error', 'error' => 'invalid_subscribe']
					: ['type' => 'subscribed', 'types' => $types];
				if ($types !== null) {
					$peer['types'] = $types;
					$peer['denied'] = [];
				}
				$peer['out'] .= StatusWebSocket::frame(1, json_encode($reply, JSON_THROW_ON_ERROR));
				if (strlen($peer['out']) > 131072) {
					$this->drop($id);
					return;
				}
				continue;
			}
			$peer['out'] .= StatusWebSocket::frame($opcode, $data);
			if (strlen($peer['out']) > 131072) {
				$this->drop($id);
				return;
			}
			if ($opcode === 8) {
				$peer['closing'] = true;
				$peer['deadline'] = self::tick() + 2;
				return;
			}
		}
	}

	private function publish(int $now): void
	{
		$active = array_filter($this->peers, static fn(array $peer): bool => $peer['binding'] !== null && !$peer['closing']);
		if ($active === []) {
			return;
		}
		try {
			// A peer with a queued frame misses this sample. A peer without a subscription costs no collection.
			$ready = array_filter($active, static fn(array $peer): bool => $peer['out'] === '');
			$handles = array_values(array_unique(array_column($active, 'binding')));
			$writable = array_values(array_unique(array_column(
				array_filter($ready, static fn(array $peer): bool => $peer['types'] !== []), 'binding')));
			$wanted = array_values(array_intersect(LiveSubscription::TYPES,
				array_merge([], ...array_column(array_filter($ready, static fn(array $peer): bool => $peer['types'] !== []), 'types'))));
			$result = ($this->poll)($handles, $writable, $now, $wanted);
			if (!is_array($result['authorized'] ?? null) || !array_is_list($result['authorized'])) {
				throw new RuntimeException('Invalid status authorization response.');
			}
			foreach ($active as $id => $peer) {
				if (!in_array($peer['binding'], $result['authorized'], true)) {
					$this->close($id, 1008);
					unset($ready[$id]);
				}
			}
			if ($ready === []) {
				return;
			}
			$samples = $result['samples'] ?? [];
			$grants = $result['grants'] ?? [];
			if (!is_array($samples) || !is_array($grants)) {
				throw new RuntimeException('Invalid live status sample.');
			}
			$frames = [];
			foreach ($samples as $type => $payload) {
				if ($payload === null || !in_array($type, LiveSubscription::TYPES, true)) {
					continue;
				}
				if (!is_array($payload) || ($type === 'interfaces' && !array_is_list($payload))) {
					throw new RuntimeException('Invalid live status sample.');
				}
				$data = json_encode(['type' => $type, 'at' => $now, 'data' => $payload],
					JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
				if (strlen($data) > 65535) {
					throw new RuntimeException("The $type status exceeds the live frame limit.");
				}
				$frames[$type] = StatusWebSocket::frame(1, $data);
			}
			foreach (array_keys($ready) as $id) {
				$peer = &$this->peers[$id];
				$granted = $grants[$peer['binding']] ?? [];
				$out = '';
				$denied = array_values(array_diff($peer['types'], is_array($granted) ? $granted : []));
				if ($denied !== $peer['denied']) {
					$peer['denied'] = $denied;
					$out .= StatusWebSocket::frame(1, json_encode(['type' => 'denied', 'types' => $denied], JSON_THROW_ON_ERROR));
				}
				foreach ($peer['types'] as $type) {
					if (!in_array($type, $denied, true)) {
						$out .= $frames[$type] ?? '';
					}
				}
				$peer['out'] = $out;
				unset($peer);
			}
		} catch (Throwable) {
			foreach (array_keys($active) as $id) {
				$this->close($id, 1011);
			}
		}
	}

	private function close(int $id, int $code): void
	{
		if (!isset($this->peers[$id])) {
			return;
		}
		// Do not finish sending a queued status after its authorization expires.
		if ($this->peers[$id]['out'] !== '') {
			$this->drop($id);
			return;
		}
		$this->peers[$id]['closing'] = true;
		$this->peers[$id]['deadline'] = self::tick() + 2;
		$this->peers[$id]['out'] = StatusWebSocket::frame(8, pack('n', $code));
	}

	private function drop(int $id): void
	{
		$binding = $this->peers[$id]['binding'];
		fclose($this->peers[$id]['stream']);
		unset($this->peers[$id]);
		if ($binding !== null && $this->release !== null) {
			try {
				($this->release)($binding);
			} catch (Throwable) {
				// The broker also expires abandoned handles. Other clients must continue when it restarts.
			}
		}
	}
}
