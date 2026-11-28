<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/** A signed-in session on the other node: sends registered management commands with the session key. */
final readonly class HaPeerSession {
	public function __construct(private HaPeerTransport $transport, private HaPeerTarget $target, private string $origin, private string $token, private string $fingerprint) {}

	/**
	 * @param array<string,mixed> $values the command's fields
	 * @return array<string,mixed> the `data` object of the answer
	 * @throws HaPeerFailure
	 */
	public function command(string $path, string $command, array $values): array {
		$response = $this->transport->send($this->target, 'PUT', $path, ['Content-Type' => 'application/json', 'Origin' => $this->origin,
			'X-FreeSense-Command' => $command, 'Authorization' => 'Bearer ' . $this->token], json_encode($values, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
		$data = $response->json()['data'] ?? null;
		if ($response->status !== 200 || !is_array($data)) {
			throw HaPeerFailure::fromResponse($response, $response->fingerprint !== '' ? $response->fingerprint : $this->fingerprint, 'peer_error');
		}
		return $data;
	}
}
