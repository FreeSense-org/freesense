<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use DOMDocument;
use DOMXPath;
use RuntimeException;

/**
 * Bounded http and https downloads for URL aliases. The certificate is checked unless System > Advanced > Firewall & NAT
 * "Check certificate of aliases URLs" is off (1.2 `allowinsecurealiasesurl`); a checked https download never follows a
 * redirect to http. The 1.2 proxy settings apply. URLs may hold credentials, so no message contains one.
 *
 * A cut off list must never replace a good one, and PHP's own chunk decoding accepts a reply that simply stops. So the
 * body is taken raw: it counts only with a Content-Length that is reached, or with chunks up to the closing one. A reply
 * that ends where the server hangs up is refused.
 */
final readonly class UrlDownload {
	private const int REDIRECTS = 5;
	private const int SECONDS = 120;

	public function __construct(private bool $verify = true, private ?string $proxy = null, private ?string $proxyLogin = null,
		private string $authorities = '/etc/ssl/certs') {}

	public static function fromDocument(DOMDocument $doc): self {
		$xpath = new DOMXPath($doc);
		$text = static fn(string $name): string => trim($xpath->evaluate('string(/freesense/system/' . $name . ')'));
		$host = $text('proxyurl');
		$port = $text('proxyport') ?: '3128';
		$user = $text('proxyuser');
		return new self($xpath->query('/freesense/system/allowinsecurealiasesurl')->length === 0,
			$host === '' ? null : 'tcp://' . (str_contains($host, ':') ? "[$host]" : $host) . ':' . $port,
			$host === '' || $user === '' ? null : base64_encode($user . ':' . $text('proxypass')));
	}

	/** Write the document at the URL to the file; throws, leaving nothing usable, unless it arrived complete. */
	public function fetch(string $url, string $destination, int $limit): void {
		$secure = strncasecmp($url, 'https:', 6) === 0;
		// One deadline for the whole download, redirects included.
		$deadline = time() + self::SECONDS;
		for ($hop = 0; $hop <= self::REDIRECTS; ++$hop) {
			if (!UrlAlias::validUrl($url)) throw new RuntimeException('The list address is not an http or https URL.');
			$https = strncasecmp($url, 'https:', 6) === 0;
			if ($this->verify && $secure && !$https) throw new RuntimeException('An https list redirected to http.');
			$header = ['Connection: close'];
			if (time() >= $deadline) throw new RuntimeException('The download did not finish.');
			if ($this->proxyLogin !== null) $header[] = 'Proxy-Authorization: Basic ' . $this->proxyLogin;
			$context = stream_context_create([
				'http' => ['follow_location' => 0, 'timeout' => min(30, max(1, $deadline - time())), 'ignore_errors' => true, 'protocol_version' => 1.1,
					'auto_decode' => false,
					'user_agent' => 'FreeSense', 'header' => $header]
					+ ($this->proxy === null ? [] : ['proxy' => $this->proxy, 'request_fulluri' => !$https]),
				'ssl' => ['verify_peer' => $this->verify, 'verify_peer_name' => $this->verify, 'allow_self_signed' => !$this->verify]
					+ (is_dir($this->authorities) ? ['capath' => $this->authorities] : []),
			]);
			$stream = @fopen($url, 'rb', false, $context);
			if ($stream === false) {
				throw new RuntimeException($this->verify && $https ? 'The server could not be reached or its certificate was not accepted.'
					: 'The server could not be reached.');
			}
			try {
				$status = 0;
				$length = $location = $encoding = null;
				foreach (stream_get_meta_data($stream)['wrapper_data'] ?? [] as $line) {
					if (preg_match('/\AHTTP\/\S+ ([0-9]{3})/', $line, $m) === 1) $status = (int)$m[1];
					elseif (preg_match('/\ALocation:\s*(\S+)/i', $line, $m) === 1) $location = $m[1];
					elseif (preg_match('/\AContent-Length:\s*([0-9]{1,12})\s*\z/i', $line, $m) === 1) $length = (int)$m[1];
					elseif (preg_match('/\ATransfer-Encoding:\s*(.*?)\s*\z/i', $line, $m) === 1) $encoding = strtolower($m[1]);
				}
				if ($status >= 300 && $status < 400 && $location !== null) {
					$url = self::follow($url, $location);
					continue;
				}
				if ($status !== 200) throw new RuntimeException("The server answered with status $status.");
				if ($encoding !== null && $encoding !== 'chunked') throw new RuntimeException('The server used an unknown transfer encoding.');
				if ($encoding === null && $length === null) {
					throw new RuntimeException('The server did not say how long the list is, so a cut off download could not be told apart.');
				}
				$this->copy($stream, $destination, $limit, $encoding === null ? $length : null, $deadline);
				return;
			} finally {
				fclose($stream);
			}
		}
		throw new RuntimeException('The list redirected too often.');
	}

	private static function follow(string $from, string $location): string {
		if (preg_match('/\A[a-z][a-z0-9+.-]*:/i', $location) === 1) return $location;
		$parts = parse_url($from);
		$origin = $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
		if (str_starts_with($location, '//')) return $parts['scheme'] . ':' . $location;
		return $origin . (str_starts_with($location, '/') ? $location : preg_replace('/[^\/]*\z/', '', $parts['path'] ?? '/') . $location);
	}

	/** @param ?int $length the declared length; null for a chunked reply */
	private function copy($stream, string $destination, int $limit, ?int $length, int $deadline): void {
		$out = @fopen($destination, 'wb');
		if ($out === false) throw new RuntimeException('The list cannot be stored.');
		try {
			stream_set_timeout($stream, 30);
			$size = 0;
			if ($length !== null) {
				if ($length > $limit) throw new RuntimeException('The list is larger than allowed.');
				$this->take($stream, $out, $length, $deadline);
				return;
			}
			while (true) {
				$line = $this->line($stream);
				if (preg_match('/\A([0-9a-fA-F]{1,8})[ \t]*(?:;.*)?\r\n\z/', $line, $m) !== 1) throw new RuntimeException('The download was cut short.');
				$chunk = (int)hexdec($m[1]);
				if ($chunk === 0) break;
				if (($size += $chunk) > $limit) throw new RuntimeException('The list is larger than allowed.');
				$this->take($stream, $out, $chunk, $deadline);
				if ($this->line($stream) !== "\r\n") throw new RuntimeException('The download was cut short.');
			}
			// Trailer fields, then the empty line that ends the reply.
			for ($fields = 0; ($line = $this->line($stream)) !== "\r\n"; ++$fields) {
				if ($line === '' || $fields > 32) throw new RuntimeException('The download was cut short.');
			}
		} finally {
			fclose($out);
		}
	}

	private function line($stream): string {
		$line = fgets($stream, 1024);
		return $line === false ? '' : $line;
	}

	/** Copy exactly this many bytes. */
	private function take($stream, $out, int $bytes, int $deadline): void {
		while ($bytes > 0) {
			$part = fread($stream, min(65536, $bytes));
			if ($part === false || ($part === '' && feof($stream))) throw new RuntimeException('The download was cut short.');
			if (stream_get_meta_data($stream)['timed_out'] || time() > $deadline) throw new RuntimeException('The download did not finish.');
			if (fwrite($out, $part) !== strlen($part)) throw new RuntimeException('The list cannot be stored.');
			$bytes -= strlen($part);
		}
	}
}
