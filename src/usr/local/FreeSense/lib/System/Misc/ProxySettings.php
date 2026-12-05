<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Misc;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\ConfigSection;
use Throwable;

/**
 * The outbound proxy of System > Advanced > Miscellaneous, in the forms its consumers need: cURL options (update fetcher), the
 * environment libfetch reads for pkg, and the host and credentials for a CONNECT tunnel (notification channels). One reader
 * keeps every outbound caller on the same saved values. The password never leaves this object except as the option or header
 * the consumer sends to the proxy.
 */
final readonly class ProxySettings {
	public const int DEFAULT_PORT = 3128;

	private function __construct(public string $host, public int $port, public string $user, private string $password) {}

	public static function create(string $host, ?int $port, string $user = '', string $password = ''): ?self {
		$host = trim($host);
		if ($host === '' || preg_match('/[\s\/@\x00-\x1F\x7F]/', $host) === 1) return null;
		$port = $port !== null && $port > 0 && $port < 65536 ? $port : self::DEFAULT_PORT;
		$user = str_contains($user, ':') || preg_match('/[\x00-\x1F\x7F]/', $user) === 1 ? '' : $user;
		return new self($host, $port, $user, $user === '' ? '' : $password);
	}

	/** Null when no proxy is saved. */
	public static function fromDocument(DOMDocument $document): ?self {
		$system = ConfigSection::find($document, 'system');
		$port = trim($system->text('proxyport') ?? '');
		return self::create($system->text('proxyurl') ?? '', ctype_digit($port) ? (int)$port : null, trim($system->text('proxyuser') ?? ''), $system->text('proxypass') ?? '');
	}

	/** The saved proxy of this appliance; null when none is saved or the configuration cannot be read (a fetch then goes direct, as before). */
	public static function standard(?string $directory = null): ?self {
		try {
			$directory ??= getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense';
			return is_dir($directory) && is_file($directory . '/config.xml') ? self::fromDocument((new ConfigurationStore($directory))->document()) : null;
		} catch (Throwable) {
			return null;
		}
	}

	public function url(): string {
		return 'http://' . (str_contains($this->host, ':') && !str_starts_with($this->host, '[') ? '[' . $this->host . ']' : $this->host) . ':' . $this->port;
	}

	public function hasLogin(): bool {
		return $this->user !== '' && $this->password !== '';
	}

	/** @return array<int,mixed> options for curl_setopt_array */
	public function curlOptions(): array {
		$options = [CURLOPT_PROXY => $this->url(), CURLOPT_PROXYPORT => $this->port];
		if ($this->hasLogin()) $options[CURLOPT_PROXYUSERPWD] = rawurlencode($this->user) . ':' . rawurlencode($this->password);
		return $options;
	}

	/** libfetch (pkg) reads HTTP_PROXY and HTTP_PROXY_AUTH; the credentials go in the environment of that one process only. @return array<string,string> */
	public function environment(): array {
		$environment = ['HTTP_PROXY' => $this->url()];
		if ($this->hasLogin()) $environment['HTTP_PROXY_AUTH'] = 'basic:*:' . $this->user . ':' . $this->password;
		return $environment;
	}

	/** The Proxy-Authorization header value of a CONNECT request, null without a login. */
	public function authorization(): ?string {
		return $this->hasLogin() ? 'Basic ' . base64_encode($this->user . ':' . $this->password) : null;
	}
}
