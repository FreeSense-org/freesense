<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use Closure;
use RuntimeException;

/* Length-prefixed packets; one fresh challenge authenticates one request on this Unix connection. */
final readonly class ManagementReadChannel {
	public const string DIRECTORY = '/var/run/freesense-management';
	private const int REQUEST_BYTES = 4096;
	private const int RESPONSE_BYTES = 1048576;

	public function __construct(private string $directory = self::DIRECTORY) {}

	public function request(array $fields): ManagementResponse {
		return ManagementResponse::fromPacket($this->exchange('read.sock', 'peer.key', $fields));
	}

	/** Only the dedicated live worker holds the proof for this channel. */
	public function control(array $packet): array {
		$response = $this->exchange('live-control.sock', 'live-peer.key', $packet);
		if (array_keys($response) !== ['result'] || !is_array($response['result'])) {
			throw new RuntimeException('Live status service unavailable.');
		}
		return $response['result'];
	}

	private function exchange(string $socket, string $proofFile, array $fields): array {
		$file = $this->directory . '/' . $proofFile;
		$key = @file_get_contents($file, length: 33);
		if ($key === false || strlen($key) !== 32) {
			throw new RuntimeException('Management reader is unavailable.');
		}
		$stream = @stream_socket_client('unix://' . $this->directory . '/' . $socket, timeout: 1);
		if ($stream === false) {
			throw new RuntimeException('Management reader is unavailable.');
		}
		try {
			stream_set_blocking($stream, false);
			$deadline = hrtime(true) + 2000000000;
			$challenge = self::readBytes($stream, 32, $deadline);
			$packet = json_encode($fields, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
			$proof = hash_hmac('sha256', $challenge . $packet, $key, true);
			self::sendPacket($stream, $proof . $packet, self::REQUEST_BYTES, $deadline);
			$response = self::receivePacket($stream, self::RESPONSE_BYTES, hrtime(true) + 10000000000);
			return json_decode($response, true, 32, JSON_THROW_ON_ERROR);
		} finally {
			fclose($stream);
		}
	}

	public static function serve($stream, string $key, Closure $protectedRead): void {
		self::servePacket($stream, $key, static function (string $packet) use ($protectedRead): array {
			try {
				$fields = json_decode($packet, true, 4, JSON_THROW_ON_ERROR);
				$response = LanManagementRead::dispatch($fields, null, $protectedRead);
			} catch (\Throwable) {
				$response = ManagementResponse::error(503, 'unavailable', 'The management service is unavailable.');
			}
			return $response->packet();
		});
	}

	public static function serveControl($stream, string $key, Closure $control): void {
		self::servePacket($stream, $key, static function (string $packet) use ($control): array {
			try {
				return ['result' => $control(json_decode($packet, true, 4, JSON_THROW_ON_ERROR))];
			} catch (\Throwable) {
				return ['unavailable' => true];
			}
		});
	}

	private static function servePacket($stream, string $key, Closure $dispatch): void {
		stream_set_blocking($stream, false);
		$deadline = hrtime(true) + 2000000000;
		$challenge = random_bytes(32);
		self::writeBytes($stream, $challenge, $deadline);
		$request = self::receivePacket($stream, self::REQUEST_BYTES, $deadline);
		$packet = substr($request, 32);
		if (!hash_equals(hash_hmac('sha256', $challenge . $packet, $key, true), substr($request, 0, 32))) {
			return;
		}
		$encoded = json_encode($dispatch($packet), JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
		self::sendPacket($stream, $encoded, self::RESPONSE_BYTES, hrtime(true) + 2000000000);
	}

	private static function receivePacket($stream, int $limit, int $deadline): string {
		$size = unpack('Nsize', self::readBytes($stream, 4, $deadline))['size'];
		if ($size < 1 || $size > $limit) {
			throw new RuntimeException('Invalid management packet length.');
		}
		return self::readBytes($stream, $size, $deadline);
	}

	private static function sendPacket($stream, string $value, int $limit, int $deadline): void {
		if (strlen($value) > $limit) {
			throw new RuntimeException('Management packet exceeded its limit.');
		}
		self::writeBytes($stream, pack('N', strlen($value)) . $value, $deadline);
	}

	private static function readBytes($stream, int $length, int $deadline): string {
		$value = '';
		while (strlen($value) < $length) {
			self::ready($stream, true, $deadline);
			$chunk = fread($stream, min(8192, $length - strlen($value)));
			if ($chunk === false || $chunk === '') {
				throw new RuntimeException('Incomplete management packet.');
			}
			$value .= $chunk;
		}
		return $value;
	}

	private static function writeBytes($stream, string $value, int $deadline): void {
		for ($offset = 0; $offset < strlen($value); $offset += $written) {
			self::ready($stream, false, $deadline);
			$written = @fwrite($stream, substr($value, $offset, 8192));
			if (!$written) {
				throw new RuntimeException('Incomplete management packet.');
			}
		}
	}

	private static function ready($stream, bool $reading, int $deadline): void {
		$remaining = intdiv($deadline - hrtime(true), 1000);
		$read = $reading ? [$stream] : [];
		$write = $reading ? [] : [$stream];
		$except = null;
		if ($remaining <= 0 || @stream_select($read, $write, $except, intdiv($remaining, 1000000), $remaining % 1000000) !== 1) {
			throw new RuntimeException('Management connection timed out.');
		}
	}
}
