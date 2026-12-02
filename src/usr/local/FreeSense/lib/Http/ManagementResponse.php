<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Live\StatusWebSocket;

/* Send typed HTTP responses through the same header and serialization boundary. */
final readonly class ManagementResponse {
	public function __construct(private int $status, private array|string|FileAttachment $body,
		private string $type = 'application/json', private array $headers = []) {}

	public static function error(int $status, string $code, string $message, array $headers = []): self {
		return new self($status, ['error' => ['code' => $code, 'message' => $message]], headers: $headers);
	}

	public static function attachment(FileAttachment $file): self {
		return new self(200, $file, 'application/octet-stream', [
			'Content-Disposition' => 'attachment; filename="' . $file->filename . '"',
			'Content-Length' => (string)$file->size,
		]);
	}

	public static function liveTicket(string $ticket, string $socketOrigin): self {
		return new self(200, ['data' => ['ticket' => $ticket, 'protocol' => StatusWebSocket::PROTOCOL,
			'path' => StatusWebSocket::PATH, 'url' => $socketOrigin . StatusWebSocket::PATH]]);
	}

	public static function asset(string $prefix, array $file, bool $localSignIn = false, bool $keySignIn = false): self {
		$body = file_get_contents($prefix . '/' . $file[0]);
		if ($body === false) {
			throw new \RuntimeException('Unavailable management asset.');
		}
		if ($localSignIn && $file === ManagementRoute::Shell->publicFile()) {
			$body = str_replace('<form id="credentials"', '<form id="credentials" data-local-sign-in' . ($keySignIn ? ' data-key-sign-in' : ''), $body);
		}
		return new self(200, $body, $file[1], $file[1] === 'font/woff2' ? ['Cache-Control' => 'public, max-age=604800'] : []);
	}

	/** The body of a JSON response, or null for an asset, an attachment or an empty answer. */
	public function jsonBody(): ?array {
		return $this->type === 'application/json' && is_array($this->body) ? $this->body : null;
	}

	public function withBody(array $body): self {
		return new self($this->status, $body, $this->type, $this->headers);
	}

	/** Only a response from the fixed protected reader can take this path. */
	public function packet(): array {
		if ($this->body instanceof FileAttachment) {
			throw new \LogicException('File attachments are confined to local management.');
		}
		return ['status' => $this->status, 'type' => $this->type, 'headers' => $this->headers, 'body' => $this->body];
	}

	public static function fromPacket(array $packet): self {
		if (!in_array($packet['status'] ?? null, [200, 400, 401, 403, 404, 405, 413, 414, 415, 422, 503], true)
			|| !in_array($packet['type'] ?? null, ['application/json', 'text/html'], true)
			|| !in_array($packet['headers'] ?? null, [[], ['WWW-Authenticate' => 'Bearer'], ['Allow' => 'GET'], ['Allow' => 'POST']], true)
			|| !(is_array($packet['body'] ?? null) || is_string($packet['body'] ?? null))) {
			throw new \UnexpectedValueException('Invalid protected response.');
		}
		return new self($packet['status'], $packet['body'], $packet['type'], $packet['headers']);
	}

	public function send(?string $socketOrigin = null, bool $cgi = false): void {
		$policy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'"
			. ($socketOrigin === null ? '' : ' ' . $socketOrigin) . "; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
		$headers = ['Content-Type' => $this->type . ($this->body instanceof FileAttachment || $this->type === 'font/woff2' ? '' : '; charset=utf-8'), 'Cache-Control' => 'no-store',
			'X-Content-Type-Options' => 'nosniff', 'Referrer-Policy' => 'no-referrer', 'Content-Security-Policy' => $policy];
		$headers = array_replace($headers, $this->headers);
		if ($cgi) {
			$reason = match ($this->status) {
				200 => 'OK', 304 => 'Not Modified', 400 => 'Bad Request', 401 => 'Unauthorized', 403 => 'Forbidden', 404 => 'Not Found',
				405 => 'Method Not Allowed', 413 => 'Content Too Large', 414 => 'URI Too Long',
				415 => 'Unsupported Media Type', 422 => 'Unprocessable Content', default => 'Service Unavailable',
			};
			echo 'Status: ', $this->status, ' ', $reason, "\r\n";
		} else {
			http_response_code($this->status);
		}
		foreach ($headers as $name => $value) {
			if ($cgi) {
				echo $name, ': ', $value, "\r\n";
			} else {
				header("$name: $value");
			}
		}
		if ($cgi) echo "\r\n";
		if ($this->body instanceof FileAttachment) {
			$this->body->send();
			return;
		}
		$body = is_string($this->body) ? $this->body : json_encode($this->body, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
		if ($cgi) {
			self::writeToPipe($body);
			return;
		}
		echo $body;
	}

	/** A CGI body can exceed the pipe buffer. Wait for the reader instead of letting a full pipe drop the rest of the body. */
	private static function writeToPipe(string $data): void {
		flush();
		$out = fopen('php://stdout', 'wb');
		stream_set_blocking($out, true);
		$deadline = hrtime(true) + 10_000_000_000;
		for ($offset = 0, $length = strlen($data); $offset < $length && hrtime(true) < $deadline;) {
			$written = fwrite($out, substr($data, $offset, 16384));
			if ($written === false) {
				break;
			}
			if ($written === 0) {
				usleep(1000);
				continue;
			}
			$offset += $written;
		}
		fclose($out);
	}
}
