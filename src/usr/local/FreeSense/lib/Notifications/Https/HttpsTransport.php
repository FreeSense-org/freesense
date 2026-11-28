<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

/** Sends one request to one already-vetted address. The certificate must be valid for the request's host name. */
interface HttpsTransport {
	/** @throws HttpsFailure when the connection, the certificate or the answer fails */
	public function post(string $address, HttpsRequest $request, int $timeoutSeconds): HttpsResponse;
}
