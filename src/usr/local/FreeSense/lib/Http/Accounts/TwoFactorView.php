<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\TwoFactor\ClockStatus;
use FreeSense\Auth\TwoFactor\TwoFactorAccounts;
use FreeSense\Http\ManagementResponse;
use FreeSense\System\Ssh\SshTwoFactorService;

/** The own two-factor state, for Account > Security. It carries no secret and no recovery code. */
final class TwoFactorView {
	/** The own state, for Account > Security. */
	public const string PATH = TwoFactorForm::SELF;

	public static function account(DOMDocument $document, ApiIdentity $identity, ?ClockStatus $clock = null, ?SshTwoFactorService $ssh = null): ManagementResponse {
		if (!$identity->session) return ManagementResponse::error(403, 'session_required', 'Only a signed-in browser session reads its two-factor state.');
		$accounts = new TwoFactorAccounts($document);
		$user = $identity->username;
		return new ManagementResponse(200, ['data' => ['local' => $identity->localAccount, 'enrolled' => $accounts->enrolled($user),
			'required' => $accounts->required($user), 'recoveryRemaining' => $accounts->recoveryRemaining($user),
			'clockSynchronised' => ($clock ?? new ClockStatus())->synchronised(), 'sshApplied' => ($ssh ?? new SshTwoFactorService())->applied()]]);
	}
}
