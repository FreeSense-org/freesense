<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Channels;

use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * An https target for a webhook. The URL itself is a secret for most services, so nothing here prints it back:
 * `describe()` names only the host.
 */
final readonly class WebhookUrl {
	public const int MAX_BYTES = 1024;

	private function __construct(public string $host, public int $port, public string $target, public bool $literal) {}

	/** @throws InvalidArgumentException with a message that never contains the URL */
	public static function parse(string $url): self {
		if ($url === '' || strlen($url) > self::MAX_BYTES || preg_match('/[^\x21-\x7e]/', $url) === 1) {
			throw new InvalidArgumentException('Enter an https address of at most ' . self::MAX_BYTES . ' characters without spaces or control characters.');
		}
		if (!str_starts_with(strtolower($url), 'https://')) {
			throw new InvalidArgumentException('Only https addresses are accepted.');
		}
		$parts = parse_url($url);
		if ($parts === false || !isset($parts['host']) || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])
			|| str_contains($url, '#') || str_contains($url, '\\')) {
			throw new InvalidArgumentException('Enter an https address with a host name, without user name, password or fragment.');
		}
		$host = strtolower(trim($parts['host'], '[]'));
		$literal = filter_var($host, FILTER_VALIDATE_IP) !== false;
		if (!$literal && !(str_contains($host, '.') && TextFormat::Hostname->accepts($host))) {
			throw new InvalidArgumentException('Enter a host name with a domain, or an IP address.');
		}
		$port = $parts['port'] ?? 443;
		if ($port < 1 || $port > 65535) {
			throw new InvalidArgumentException('The port must be from 1 to 65535.');
		}
		$path = ($parts['path'] ?? '') === '' ? '/' : $parts['path'];
		return new self($host, $port, $path . (isset($parts['query']) ? '?' . $parts['query'] : ''), $literal);
	}

	/** Everything after the host: the whole target, each path segment and each query value, for redaction. */
	public function secretParts(): array {
		$parts = [$this->target];
		$path = explode('?', $this->target, 2);
		foreach (explode('/', $path[0]) as $segment) {
			$parts[] = rawurldecode($segment);
			$parts[] = $segment;
		}
		parse_str($path[1] ?? '', $query);
		array_walk_recursive($query, static function (mixed $value) use (&$parts): void {
			$parts[] = (string)$value;
		});
		return array_values(array_filter(array_unique($parts), static fn(string $part): bool => strlen($part) >= 4));
	}

	public function describe(): string {
		return $this->host . ($this->port === 443 ? '' : ':' . $this->port);
	}
}
