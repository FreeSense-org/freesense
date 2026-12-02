<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use FreeSense\Config\JsonInput;
use RuntimeException;

/* Validate a v1 deployment-factory handoff without connecting, decrypting or logging its credentials. */
final readonly class FactorySeed {
	private function __construct(public string $mode, public string $authority, public string $fingerprint, public string $transport,
		public ?string $role, private string $id, #[\SensitiveParameter] private string $bearer, #[\SensitiveParameter] private array $record) {}

	public static function parse(#[\SensitiveParameter] string $json, int $now): self {
		try {
			$object = JsonInput::decode($json, 65536);
			if (!$object instanceof \stdClass) throw new RuntimeException('Invalid Fleet provisioning seed.');
			$seed = get_object_vars($object);
			foreach (['sealed_key','tailscale'] as $field) {
				if (($seed[$field] ?? null) instanceof \stdClass) $seed[$field] = get_object_vars($seed[$field]);
			}
			if (($seed['tailscale']['sealed'] ?? null) instanceof \stdClass) $seed['tailscale']['sealed'] = get_object_vars($seed['tailscale']['sealed']);
		} catch (\InvalidArgumentException) {
			throw new RuntimeException('Invalid Fleet provisioning seed.');
		}
		$link = self::link($seed['link'] ?? null);
		$mode = $seed['mode'] ?? null;
		if (!is_array($seed) || ($seed['version'] ?? null) !== 1 || !in_array($mode, ['attended','pin','unattended'], true)
			|| (isset($seed['role']) && !in_array($seed['role'],['monitor','managed'],true)) || $link === null
			|| (array_key_exists('expires', $seed) && (!is_int($seed['expires']) || $seed['expires'] < $now))
			|| (($mode === 'unattended') !== array_key_exists('key', $seed))
			|| (($mode === 'pin') !== array_key_exists('sealed_key', $seed))) {
			throw new RuntimeException('Invalid or expired Fleet provisioning seed.');
		}
		if (($mode === 'unattended' && self::keyData($seed['key']) === null) || ($mode === 'pin' && !self::sealed($seed['sealed_key']))) {
			throw new RuntimeException('Invalid Fleet seed key material.');
		}
		if (array_key_exists('tailscale', $seed)) {
			$ts = $seed['tailscale'];
			$plain = is_array($ts) && array_key_exists('key', $ts);
			$sealed = is_array($ts) && array_key_exists('sealed', $ts);
			$valid = $plain !== $sealed && ($plain
				? ($mode === 'unattended' && is_string($ts['key']) && preg_match('/^tskey-auth-[A-Za-z0-9-]{10,200}$/D', $ts['key']))
				: self::sealed($ts['sealed']));
			if (!$valid) {
				throw new RuntimeException('Invalid Fleet seed transport material.');
			}
		}
		return new self($mode, $link[1], $link[4], ['t'=>'tunnel','s'=>'tailscale','d'=>'direct'][$link[5]], $seed['role'] ?? null, $link[2], $link[3], $seed);
	}

	public function withInvitation(callable $operation): mixed {
		return $operation($this->id, $this->bearer, $this->record);
	}

	public function __debugInfo(): array {
		return ['mode'=>$this->mode,'transport'=>$this->transport];
	}

	private static function link(#[\SensitiveParameter] mixed $link): ?array {
		if (!is_string($link)
			|| !preg_match(
			'~^https://((?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::[0-9]{1,5})?)/fleet/join#([0-9a-f]{12})\.([A-Za-z0-9_-]{43})\.([0-9a-f]{64})\.([tsd])(?:\.([A-Za-z0-9_-]{60,800}))?$~D',
			trim($link), $match)) {
			return null;
		}
		$authority = parse_url('https://' . $match[1]);
		$port = $authority['port'] ?? 443;
		return is_array($authority) && $port >= 1 && $port <= 65535 && (!isset($match[6]) || $match[5] === 's') ? $match : null;
	}

	public static function keyData(#[\SensitiveParameter] mixed $key): ?string {
		if (!is_string($key)) {
			return null;
		}
		$key = preg_replace('/[\s-]+/', '', strtoupper($key));
		if (str_starts_with($key, 'FLT')) {
			$key = substr($key, 3);
		}
		$key = strtr($key, ['O' => '0', 'I' => '1', 'L' => '1']);
		$alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
		return strlen($key) === 20 && strspn($key, $alphabet) === 20
			&& hash_equals($alphabet[ord(hash('sha256', substr($key, 0, 19), true)[0]) >> 3], $key[19]) ? substr($key, 0, 19) : null;
	}

	/** Read a pasted invitation: exactly one join link and an optional "Key:" line. Returns the link and the typed key text, or null. */
	public static function invitation(#[\SensitiveParameter] string $text): ?array {
		// The controller's fleet-join.conf can be pasted as it is: JSON writes each slash of the link as \/.
		$text = str_replace('\/', '/', $text);
		if (strlen($text) > 2048 || preg_match('/[^\x09\x0a\x0d\x20-\x7e]/', $text) === 1
			|| preg_match_all('~https://[^\s"\'<>]+~', $text, $links) !== 1 || self::link($links[0][0]) === null) {
			return null;
		}
		$key = null;
		if (preg_match('/^[ \t]*(?:Join[ \t]+)?Key[ \t]*:[ \t]*(\S[^\r\n]*?)[ \t]*\r?$/mi', $text, $line) === 1) {
			if (self::keyData($line[1]) === null) return null;
			$key = $line[1];
		}
		return ['link' => $links[0][0], 'key' => $key];
	}

	private static function sealed(mixed $parts): bool {
		if (!is_array($parts)) {
			return false;
		}
		foreach (['salt'=>16, 'nonce'=>12, 'tag'=>16, 'data'=>null] as $name => $length) {
			$value = $parts[$name] ?? null;
			$raw = is_string($value) ? base64_decode($value, true) : false;
			if ($raw === false || $raw === '' || ($length !== null && strlen($raw) !== $length)) {
				return false;
			}
		}
		return true;
	}
}
