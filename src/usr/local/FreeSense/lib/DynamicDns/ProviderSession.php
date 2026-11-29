<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use Closure;
use FreeSense\DynamicDns\Net\HttpClient;
use FreeSense\DynamicDns\Net\HttpRequest;
use FreeSense\DynamicDns\Net\HttpResponse;
use FreeSense\DynamicDns\Net\Route;
use FreeSense\DynamicDns\Providers\ProviderError;
use InvalidArgumentException;

/** The requests of one update over one route, with the optional verbose trace (secrets masked by the caller's logger). */
final readonly class ProviderSession {
	/** @param ?Closure(string):void $trace */
	public function __construct(private HttpClient $client, public Route $route, private ?Closure $trace = null) {}

	/** @throws ProviderError when no answer arrives */
	public function send(HttpRequest $request): HttpResponse {
		// The path and query can hold a token, so the trace names the method and host only.
		$this->note($request->method . ' ' . (parse_url($request->url, PHP_URL_HOST) ?: 'provider'));
		$response = $this->client->send($request, $this->route);
		if ($response->error !== '') {
			throw new ProviderError('Connection failed: ' . $response->error . '.');
		}
		$this->note('HTTP ' . $response->status . ' ' . substr($response->body, 0, 600));
		return $response;
	}

	/** @param array<string,string> $headers @param ?array{0:string,1:string} $auth */
	public function request(string $url, string $method = 'GET', array $headers = [], ?string $body = null, ?array $auth = null,
		bool $followRedirects = false, ?string $cookie = null): HttpResponse {
		try {
			$request = new HttpRequest($url, $method, $headers, $body, $auth, $followRedirects, $cookie);
		} catch (InvalidArgumentException $error) {
			throw new ProviderError($error->getMessage());
		}
		return $this->send($request);
	}

	public function note(string $line): void {
		if ($this->trace !== null) ($this->trace)($line);
	}
}
