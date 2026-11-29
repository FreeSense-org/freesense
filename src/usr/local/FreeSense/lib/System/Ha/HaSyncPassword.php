<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\ConfigSection;

/**
 * "Synchronize admin" also keeps the synchronization password up to date (pinned `hasync/new_password`): when the password
 * of the account used on the other node changes here, the other node still has the old one, so the new one is kept aside
 * until a synchronization delivered it, and then replaces it.
 */
final class HaSyncPassword {
	/** Called inside the account transaction that changes the password of $name. */
	public static function remember(DOMDocument $document, string $name, string $password): void {
		$section = ConfigSection::find($document, 'hasync');
		if ($section->exists() && $section->flag('adminsync') && $section->text('username') === $name && $password !== ''
			&& strlen($password) <= HaSyncSettings::MAX_PASSWORD) {
			$section->set('new_password', $password);
		}
	}

	public static function promote(ConfigurationStore $store): void {
		if ((string)ConfigSection::find($store->document(), 'hasync')->text('new_password') === '') {
			return;
		}
		$store->editDocument(static function (DOMDocument $document): void {
			$section = ConfigSection::find($document, 'hasync');
			$password = (string)$section->text('new_password');
			if ($password !== '') {
				$section->set('password', $password);
				$section->remove('new_password');
			}
		});
	}
}
