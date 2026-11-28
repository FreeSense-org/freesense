<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

/**
 * Sends an HTTPS request after the target is vetted: the host is resolved here, every address must pass TargetPolicy,
 * and the connection goes to that vetted address (so the answer cannot change between the check and the connection).
 * No redirect is ever followed.
 */
final readonly class HttpsPoster {
	public function __construct(private HostResolver $resolver, private HttpsTransport $transport, private int $timeoutSeconds = 10) {}

	/** @throws HttpsFailure */
	public function post(HttpsRequest $request): HttpsResponse {
		$literal = filter_var(trim($request->host, '[]'), FILTER_VALIDATE_IP) !== false;
		$addresses = $literal ? [trim($request->host, '[]')] : $this->resolver->resolve($request->host);
		if ($addresses === []) {
			throw new HttpsFailure('The host name ' . $request->host . ' could not be resolved.', true);
		}
		foreach ($addresses as $address) {
			if (TargetPolicy::refuses($address, $request->allowPrivate)) {
				throw new HttpsFailure($request->host . ' resolves to a private, local or reserved address, which is not allowed here.');
			}
		}
		return $this->transport->post($addresses[0], $request, $this->timeoutSeconds);
	}
}
