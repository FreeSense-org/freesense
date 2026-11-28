<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Notifications\Https\HostResolver;
use FreeSense\Notifications\Https\HttpsFailure;
use FreeSense\Notifications\Https\HttpsRequest;
use FreeSense\Notifications\Https\HttpsResponse;
use FreeSense\Notifications\Https\HttpsTransport;

/**
 * A resolver with fixed answers and an HTTPS transport with one scripted answer, in one object. It records every
 * lookup and every request so a test can prove what was (and was not) sent. No socket is ever opened.
 */
final class FakeHttpsTransport implements HttpsTransport, HostResolver {
	/** @var list<array{address:string,request:HttpsRequest}> */
	public array $requests = [];
	/** @var list<string> */
	public array $lookups = [];

	/** @param array<string,list<string>> $names host => addresses */
	public function __construct(public array $names = [], public ?HttpsResponse $answer = null, public ?HttpsFailure $failure = null) {
		$this->answer ??= new HttpsResponse(200, '{"ok":true}');
	}

	public function resolve(string $host): array {
		$this->lookups[] = $host;
		return $this->names[$host] ?? [];
	}

	public function post(string $address, HttpsRequest $request, int $timeoutSeconds): HttpsResponse {
		$this->requests[] = ['address' => $address, 'request' => $request];
		return $this->failure === null ? $this->answer : throw $this->failure;
	}
}
