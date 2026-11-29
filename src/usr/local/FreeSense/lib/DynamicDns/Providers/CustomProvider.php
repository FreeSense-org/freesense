<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/**
 * Any update URL: `%IP%` is replaced with the address, user and password are HTTP authentication, and the result match
 * lists the accepted answers separated by `|` (`\|` is a literal bar). An empty result match accepts any answer.
 */
final readonly class CustomProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		if ($r->updateUrl === '') {
			throw new ProviderError('No Update URL provided.');
		}
		$response = $session->request(str_replace('%IP%', $r->address, $r->updateUrl),
			auth: $r->username === '' ? null : [$r->username, $r->password]);
		if ($r->resultMatch === '') {
			return UpdateResult::success();
		}
		$answer = trim($response->body, "\t\n\r");
		foreach (preg_split('/(?<!\\\\)\|/', str_replace('%IP%', $r->address, $r->resultMatch)) ?: [] as $match) {
			if (str_replace('\\|', '|', $match) === $answer) {
				return UpdateResult::success();
			}
		}
		return UpdateResult::failure('Result did not match (HTTP ' . $response->status . ').');
	}
}
