<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use Closure;
use DOMDocument;
use FreeSense\Auth\Accounts\AccountRefused;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\TwoFactor\ClockStatus;
use FreeSense\Auth\TwoFactor\TwoFactorAdministration;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\IdentityPageReader;
use FreeSense\Http\ManagementResponse;
use FreeSense\System\Ssh\SshTwoFactorService;

/** System > User Manager > Two-Factor. The answer depends on the caller's reach and never carries a secret. */
final class TwoFactorPage implements IdentityPageReader {
	/** @param ?Closure():?bool $clock */
	public function __construct(private readonly ?Closure $clock = null, private readonly ?SshTwoFactorService $ssh = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return ManagementResponse::error(403, 'forbidden', 'Sign in to read the two-factor settings.');
	}

	public function readFor(ConfigurationStore $store, DOMDocument $document, string $path, array $query, ApiIdentity $identity): ManagementResponse {
		try {
			return new ManagementResponse(200, ['data' => (new TwoFactorAdministration($store, $this->ssh))->overview(AccountsView::holder($document, $identity),
				$document, ($this->clock ?? (new ClockStatus())->synchronised(...))())]);
		} catch (AccountRefused $refused) {
			return ManagementResponse::error(403, 'account_refused', $refused->getMessage());
		}
	}
}
