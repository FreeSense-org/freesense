<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use RuntimeException;

final class JoinProof {
	public static function material(FactorySeed $seed, #[\SensitiveParameter] array $record, #[\SensitiveParameter] ?string $typed): string {
		$key = $seed->mode === 'unattended' ? $record['key'] : $typed;
		if ($seed->mode === 'pin') {
			$pin = strtoupper(preg_replace('/[\s-]+/', '', $typed ?? ''));
			if (!preg_match('/\A[2-9A-HJ-NP-Z]{20}\z/', $pin) || !sodium_crypto_aead_aes256gcm_is_available()) {
				throw new RuntimeException('PIN enrollment needs the separate Factory PIN and native AES-GCM support.');
			}
			$sealed = [];
			foreach (['salt','nonce','tag','data'] as $part) $sealed[$part] = base64_decode($record['sealed_key'][$part],true);
			$derived = hash_pbkdf2('sha256', $pin, $sealed['salt'], 200000, 32, true);
			$key = sodium_crypto_aead_aes256gcm_decrypt($sealed['data'] . $sealed['tag'], 'FreeSense-Fleet-Seed-v1', $sealed['nonce'], $derived);
			sodium_memzero($derived);
		}
		$data = FactorySeed::keyData($key);
		if ($data === null) {
			throw new RuntimeException('The separate Factory PIN or join key was not accepted.');
		}
		return hash_hkdf('sha256', $data, 32, 'FreeSense-Fleet-Node-Join-v1', hex2bin($seed->fingerprint));
	}

	public static function exchange(#[\SensitiveParameter] string $material, string $challenge, string $nonce, string $id, string $public, string $fingerprint, string $role = 'monitor'): string {
		return hash_hmac('sha256', "enroll\0" . $challenge . $nonce . $id . $public . hex2bin($fingerprint) . ($role === 'managed' ? "\0managed" : ''), $material);
	}

	public static function code(string $node, string $controller, string $challenge, string $nonce): string {
		return sprintf('%06d', unpack('N', substr(hash('sha256', $node . $controller . $challenge . $nonce, true), 0, 4))[1] % 1000000);
	}

	public static function completion(#[\SensitiveParameter] string $material, string $id, #[\SensitiveParameter] string $key): string {
		return hash_hmac('sha256', "complete\0" . $id . hash('sha256', $key, true), $material);
	}
}
