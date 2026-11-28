<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use InvalidArgumentException;

/**
 * Talk to one instance's management socket (/var/etc/openvpn/<instance>/sock): read the status of a server or peer and
 * disconnect a client. Commands are fixed strings with validated arguments; answers are bounded and time limited.
 */
final readonly class ManagementSocket {
	private const int LIMIT = 1048576;

	public function __construct(private string $base = InstanceContext::BASE, private float $timeout = 1.0) {}

	public function available(string $instance): bool {
		return $this->connect($instance) !== null;
	}

	/** The answer of one command up to its END/SUCCESS/ERROR line, or null when the daemon cannot be reached. */
	public function command(string $instance, string $command): ?string {
		if (preg_match('/\A[a-z0-9 .:,_-]{1,128}\z/i', $command) !== 1) {
			throw new InvalidArgumentException('Invalid management command.');
		}
		$socket = $this->connect($instance);
		if ($socket === null) {
			return null;
		}
		try {
			fwrite($socket, $command . "\n");
			$answer = '';
			while (!feof($socket) && strlen($answer) < self::LIMIT) {
				$line = fgets($socket, 4096);
				if ($line === false) {
					break;
				}
				if (str_starts_with($line, '>INFO:')) {
					continue;
				}
				$answer .= $line;
				if (str_starts_with($line, 'END') || str_starts_with($line, 'SUCCESS') || str_starts_with($line, 'ERROR')) {
					break;
				}
				// `state 1` answers one line and END; `client-kill` answers SUCCESS or ERROR.
			}
			return $answer;
		} finally {
			fclose($socket);
		}
	}

	/** @return array{clients:list<array<string,string>>,routes:list<array<string,string>>}|null */
	public function serverStatus(string $instance): ?array {
		$answer = $this->command($instance, 'status 2');
		return $answer === null ? null : ManagementStatus::server($answer);
	}

	/** @return array<string,string>|null */
	public function peerStatus(string $instance): ?array {
		$state = $this->command($instance, 'state 1');
		if ($state === null) {
			return null;
		}
		$peer = ManagementStatus::peer($state);
		if ($peer['state'] === 'CONNECTED') {
			$peer = ManagementStatus::peer($state, (string)$this->command($instance, 'status 2'));
		}
		return $peer;
	}

	/** Disconnect a client by client id (`client-kill ID HALT`) or by its real address (`kill IP:PORT`). */
	public function kill(string $instance, string $remote, string $clientId): bool {
		if ($clientId !== '' && preg_match('/\A[0-9]{1,10}\z/', $clientId) === 1) {
			$command = "client-kill {$clientId} HALT";
		} elseif (self::addressWithPort($remote)) {
			$command = "kill {$remote}";
		} else {
			throw new InvalidArgumentException('Select a connected client.');
		}
		$answer = $this->command($instance, $command);
		return $answer !== null && str_contains($answer, 'SUCCESS');
	}

	public static function addressWithPort(string $value): bool {
		if (preg_match('/\A(.+):([0-9]{1,5})\z/', $value, $match) !== 1 || (int)$match[2] > 65535) {
			return false;
		}
		return filter_var(trim($match[1], '[]'), FILTER_VALIDATE_IP) !== false;
	}

	/** @return resource|null */
	private function connect(string $instance) {
		if (preg_match('/\A(?:server|client)[1-9][0-9]{0,4}\z/', $instance) !== 1) {
			throw new InvalidArgumentException('Invalid OpenVPN instance name.');
		}
		$path = $this->base . '/' . $instance . '/sock';
		if (!file_exists($path) || filetype($path) !== 'socket') {
			return null;
		}
		$socket = @stream_socket_client('unix://' . $path, $code, $error, $this->timeout);
		if ($socket === false) {
			return null;
		}
		stream_set_timeout($socket, (int)ceil($this->timeout));
		return $socket;
	}
}
