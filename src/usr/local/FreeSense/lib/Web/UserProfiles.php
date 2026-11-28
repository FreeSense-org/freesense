<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Web;

use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * The profile record of one local user: its personal appearance and preferences, kept in the private configuration
 * directory beside the account's dashboard layout. Display name and e-mail stay on the user entry.
 *
 * The record is bound to the user name and UID, so a replacement account never inherits a former owner's profile.
 * It is created when the account is created or first signs in, follows a rename and is deleted with the user.
 */
final class UserProfiles {
	private const string RECORD = 'profile';
	private const string LAYOUT = 'dashboard';

	/** Stable key of one account across all of its credentials. */
	public static function owner(string $username, ?string $uid): string {
		return hash('sha256', "freesense-dashboard\0" . ($uid === null ? $username : $username . "\0" . $uid));
	}

	public static function path(string $directory, string $owner): string {
		return $directory . '/' . self::RECORD . '-' . $owner . '.json';
	}

	public static function exists(string $directory, string $owner): bool {
		return is_file(self::path($directory, $owner));
	}

	/** Gives an account without a record its default profile. An existing record is never changed. */
	public static function ensure(string $directory, string $owner): void {
		$file = self::path($directory, $owner);
		if (is_file($file)) return;
		PrivateFile::replace($file, "{}\n");
	}

	/** Deletes the profile and the dashboard layout of an account that no longer exists. */
	public static function remove(string $directory, string $owner): void {
		foreach ([self::RECORD, self::LAYOUT] as $kind) {
			$file = $directory . '/' . $kind . '-' . $owner . '.json';
			if (is_file($file) && !unlink($file)) throw new RuntimeException('A deleted account profile could not be removed.');
		}
	}

	/** A renamed account keeps its profile and layout under the new name. */
	public static function move(string $directory, string $from, string $to): void {
		if ($from === $to) return;
		foreach ([self::RECORD, self::LAYOUT] as $kind) {
			$old = $directory . '/' . $kind . '-' . $from . '.json';
			if (is_file($old) && !rename($old, $directory . '/' . $kind . '-' . $to . '.json')) {
				throw new RuntimeException('A renamed account profile could not be moved.');
			}
		}
	}
}
