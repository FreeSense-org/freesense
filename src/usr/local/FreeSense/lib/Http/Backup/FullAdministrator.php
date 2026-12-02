<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Http\Accounts\AccountsView;
use FreeSense\Http\FormError;

/**
 * A backup holds every password hash and key, and a restore or import replaces every user, so whoever may run one can
 * make themselves anything. As the pinned backup privilege (root equivalent), it takes an administrator with all pages
 * signing in as themselves, whatever narrower grant reached the command.
 */
final class FullAdministrator {
	public static function allows(DOMDocument $document, ApiIdentity $identity): bool {
		return $identity->unrestricted() && AccountsView::holder($document, $identity)->superuser();
	}

	public static function permit(DOMDocument $document, callable $authorize, string $message): void {
		$user = $authorize($document);
		if (!$user instanceof ApiIdentity || !self::allows($document, $user)) {
			throw new FormError(403, 'forbidden', $message);
		}
	}
}
