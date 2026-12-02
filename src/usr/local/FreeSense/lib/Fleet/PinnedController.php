<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use RuntimeException;

/** DANE-EE selector 0 pins the complete leaf certificate on the connection carrying the bearer. */
final readonly class PinnedController {
	public function __construct(private FactorySeed $seed, private string $configDir = '/cf/conf/freesense') {}

	public function request(string $method, string $path, #[\SensitiveParameter] string $bearer, #[\SensitiveParameter] ?array $body): array {
		if (!in_array([$method,$path], [['POST','/fleet/join/begin'],['POST','/fleet/join/enroll'],
			['POST','/fleet/join/complete'],['POST','/fleet/join/abort']], true)
			&& !($method === 'GET' && preg_match('~\A/fleet/join/status/e-[a-z0-9]{16,40}\z~', $path))) {
			throw new RuntimeException('Unknown Fleet enrollment operation.');
		}
		if (!preg_match('/\A[A-Za-z0-9_-]{43}\z/', $bearer)) throw new RuntimeException('Invalid Fleet invitation.');
		[$status, $data] = PinnedConnection::forPeer($this->configDir, $this->seed->authority, $this->seed->fingerprint)
			->request($method, $path, $bearer, $body);
		if ($status !== 200) {
			throw new RuntimeException(match ($data->error->code ?? '') {
				'token_expired','token_used','invitation_burned' => 'The invitation expired, was consumed or was withdrawn.',
				'binding_mismatch','instance_mismatch' => 'The invitation belongs to another appliance.',
				'bad_proof' => 'The Fleet invitation proof was refused.',
				default => 'The controller refused the enrollment step.',
			});
		}
		return get_object_vars($data);
	}
}
