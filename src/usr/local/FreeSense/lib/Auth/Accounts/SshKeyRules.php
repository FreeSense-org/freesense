<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use InvalidArgumentException;

/**
 * SSH public keys for authorized_keys. Only plain key lines are accepted (type, base64 blob, optional comment):
 * a leading options field (command=, from=, ...) is refused, so a key line can never run a forced command or lift a restriction.
 */
final readonly class SshKeyRules {
	public const int MAX_KEYS = 20;
	public const int MAX_LINE = 4096;
	private const array TYPES = ['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
		'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'];

	/**
	 * @return string '' or the keys, one per line, each line ending in a newline
	 * @throws InvalidArgumentException with a message fit for the editor
	 */
	public function normalize(string $text): string {
		if (strlen($text) > self::MAX_KEYS * self::MAX_LINE) {
			throw new InvalidArgumentException('The authorized keys are too long.');
		}
		$lines = [];
		foreach (preg_split('/\r\n|\r|\n/', $text) as $line) {
			$line = trim($line);
			if ($line === '' || $line[0] === '#') {
				continue;
			}
			$lines[] = $this->line($line);
		}
		if (count($lines) > self::MAX_KEYS) {
			throw new InvalidArgumentException('At most ' . self::MAX_KEYS . ' authorized keys are allowed.');
		}
		if (count(array_unique(array_map(static fn(string $line): string => explode(' ', $line)[1], $lines))) !== count($lines)) {
			throw new InvalidArgumentException('An authorized key is listed twice.');
		}
		return $lines === [] ? '' : implode("\n", $lines) . "\n";
	}

	/** The number of key lines in stored text (blank lines and comments do not count). */
	public function count(string $stored): int {
		$count = 0;
		foreach (preg_split('/\r\n|\r|\n/', $stored) as $line) {
			$line = trim($line);
			$count += $line !== '' && $line[0] !== '#' ? 1 : 0;
		}
		return $count;
	}

	private function line(string $line): string {
		if (strlen($line) > self::MAX_LINE) {
			throw new InvalidArgumentException('An authorized key line is too long.');
		}
		if (preg_match('/[\x00-\x08\x0a-\x1f\x7f]/', $line) === 1) {
			throw new InvalidArgumentException('An authorized key contains a control character.');
		}
		if (preg_match('/\A(\S+)[ \t]+([A-Za-z0-9+\/]+={0,2})(?:[ \t]+(.{0,256}))?\z/su', $line, $m) !== 1 || !in_array($m[1], self::TYPES, true)) {
			throw new InvalidArgumentException('Each authorized key must be a public key line: type, key and an optional comment (options are not allowed).');
		}
		$blob = base64_decode($m[2], true);
		if ($blob === false || strlen($blob) < 8) {
			throw new InvalidArgumentException('An authorized key is not valid base64.');
		}
		$length = unpack('N', substr($blob, 0, 4))[1];
		if ($length !== strlen($m[1]) || substr($blob, 4, $length) !== $m[1]) {
			throw new InvalidArgumentException('An authorized key does not match its declared type.');
		}
		return $m[1] . ' ' . $m[2] . (isset($m[3]) && trim($m[3]) !== '' ? ' ' . trim($m[3]) : '');
	}
}
