<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use RuntimeException;

/**
 * A minimal VICI client on charon's Unix socket: plain commands (`stats`, `initiate`, `terminate`, `get-pools`) and
 * streamed commands that answer with events (`list-sas` -> `list-sa`, `list-conns` -> `list-conn`). One connection per
 * call, a bounded read timeout and bounded packets; root-only socket, so callers run in the privileged router.
 */
final readonly class ViciClient {
	public const string SOCKET = '/var/run/charon.vici';

	public function __construct(private string $socket = self::SOCKET, private float $timeout = 10.0) {}

	public function available(): bool {
		$stream = @stream_socket_client('unix://' . $this->socket, $code, $error, 1.0);
		if ($stream === false) {
			return false;
		}
		fclose($stream);
		return true;
	}

	/** @param array<string,mixed> $message @return array<string,mixed> */
	public function request(string $command, array $message = []): array {
		$stream = $this->open();
		try {
			$this->write($stream, ViciCodec::packet(ViciCodec::CMD_REQUEST, $command, $message));
			$reply = $this->read($stream);
			if ($reply['type'] === ViciCodec::CMD_UNKNOWN) {
				throw new RuntimeException('charon does not know the VICI command.');
			}
			if ($reply['type'] !== ViciCodec::CMD_RESPONSE) {
				throw new RuntimeException('Unexpected VICI reply.');
			}
			return $reply['message'];
		} finally {
			fclose($stream);
		}
	}

	/** @param array<string,mixed> $message @return list<array<string,mixed>> the event messages, then the final response under 'response' is dropped */
	public function stream(string $command, string $event, array $message = [], ?array &$response = null): array {
		$stream = $this->open();
		try {
			$this->write($stream, ViciCodec::packet(ViciCodec::EVENT_REGISTER, $event));
			$confirm = $this->read($stream);
			if ($confirm['type'] !== ViciCodec::EVENT_CONFIRM) {
				throw new RuntimeException('charon refused the VICI event registration.');
			}
			$this->write($stream, ViciCodec::packet(ViciCodec::CMD_REQUEST, $command, $message));
			$events = [];
			while (true) {
				$packet = $this->read($stream);
				if ($packet['type'] === ViciCodec::EVENT && $packet['name'] === $event) {
					if (count($events) >= 10000) {
						throw new RuntimeException('Too many VICI events.');
					}
					$events[] = $packet['message'];
					continue;
				}
				if ($packet['type'] === ViciCodec::CMD_RESPONSE) {
					$response = $packet['message'];
					break;
				}
				if ($packet['type'] === ViciCodec::CMD_UNKNOWN) {
					throw new RuntimeException('charon does not know the VICI command.');
				}
			}
			$this->write($stream, ViciCodec::packet(ViciCodec::EVENT_UNREGISTER, $event));
			return $events;
		} finally {
			fclose($stream);
		}
	}

	/** @return resource */
	private function open() {
		$stream = @stream_socket_client('unix://' . $this->socket, $code, $error, $this->timeout);
		if ($stream === false) {
			throw new RuntimeException('The IPsec daemon is not running.');
		}
		stream_set_timeout($stream, (int)$this->timeout, (int)(($this->timeout - floor($this->timeout)) * 1e6));
		return $stream;
	}

	/** @param resource $stream */
	private function write($stream, string $data): void {
		for ($sent = 0; $sent < strlen($data); $sent += $n) {
			$n = fwrite($stream, substr($data, $sent));
			if ($n === false || $n === 0) {
				throw new RuntimeException('Could not write to the IPsec daemon.');
			}
		}
	}

	/** @param resource $stream @return array{type:int,name:string,message:array<string,mixed>} */
	private function read($stream): array {
		$length = unpack('N', $this->exact($stream, 4))[1];
		if ($length < 1 || $length > ViciCodec::MAX_PACKET) {
			throw new RuntimeException('Invalid VICI packet length.');
		}
		return ViciCodec::decodePacket($this->exact($stream, $length));
	}

	/** @param resource $stream */
	private function exact($stream, int $bytes): string {
		$data = '';
		while (strlen($data) < $bytes) {
			$chunk = fread($stream, $bytes - strlen($data));
			if ($chunk === false || $chunk === '') {
				$meta = stream_get_meta_data($stream);
				throw new RuntimeException($meta['timed_out'] ? 'The IPsec daemon did not answer in time.' : 'The IPsec daemon closed the connection.');
			}
			$data .= $chunk;
		}
		return $data;
	}
}
