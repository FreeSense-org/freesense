<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use DOMXPath;
use FreeSense\Auth\Accounts\PasswordHasher;
use FreeSense\Auth\LocalPrivileges;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\XmlFields;
use Throwable;

/**
 * "Password protect the console menu" (`system/disableconsolemenu`, System > Advanced > Admin Access). As in the pinned release,
 * the menu on the video and serial console then asks for a local administrator's name and password first; `root` stands for
 * the UID 0 administrator. The setting is read again before every menu choice, so saving it takes effect on a running console.
 *
 * It cannot lock out for good: without an administrator who has a password, or without a readable configuration, the menu
 * stays open. The console applies it only when init started it; single user mode and a root shell are not asked.
 */
final class ConsoleLock {
	public const int ATTEMPTS = 3;
	private bool $unlocked = false;

	/**
	 * @param bool $console whether init started this process on a physical console
	 * @param ?Closure(string):void $log one line that never carries the entered name or password
	 * @param ?Closure(int):void $pause
	 */
	public function __construct(private readonly ConfigurationStore $store, private readonly PasswordHasher $hasher,
		private readonly bool $console = true, private readonly ?Closure $log = null, private readonly ?Closure $pause = null,
		private readonly ConsoleText $text = new ConsoleText()) {}

	public function required(): bool {
		return $this->console && !$this->unlocked && $this->hashes() !== null;
	}

	/**
	 * True when the menu may be used. False after too many wrong entries or a closed terminal: the caller ends the session.
	 * @param Closure(string):?string $ask
	 * @param Closure(string):?string $askHidden
	 */
	public function open(Closure $ask, Closure $askHidden): bool {
		if (!$this->required()) {
			return true;
		}
		$say = $this->text->t('The console menu is password protected.');
		for ($try = 1; $try <= self::ATTEMPTS; $try++) {
			$name = $ask($say . "\n" . $this->text->t('User name:'));
			$password = $name === null || $name === '' ? null : $askHidden($this->text->t('Password:'));
			$accounts = $this->hashes();
			if ($accounts === null) {
				return true;
			}
			$hash = $accounts[$name ?? ''] ?? null;
			// An unknown name costs one verification too.
			$verified = $this->hasher->verify($password ?? '', $hash ?? \FreeSense\Auth\PasswordSignIn::DUMMY_HASH);
			if ($verified && $hash !== null && $password !== null) {
				return $this->unlocked = true;
			}
			if ($password !== null && $this->log !== null) {
				($this->log)('Console menu: authentication failed.');
			}
			($this->pause ?? static function (int $seconds): void { sleep($seconds); })($try * 2);
			$say = $this->text->t('Wrong user name or password.');
		}
		return false;
	}

	/** @return ?array<string,string> sign-in name to password hash, or null while the menu is not protected */
	private function hashes(): ?array {
		try {
			$path = new DOMXPath($this->store->document());
			if (!$path->evaluate('boolean(/freesense/system/disableconsolemenu)')) {
				return null;
			}
			$accounts = [];
			foreach ($path->query('/freesense/system/user') as $user) {
				// One malformed entry never opens the menu for everybody: it is only not one who may unlock it.
				try {
					$name = XmlFields::optionalText($user, 'name') ?? '';
					$owner = LocalPrivileges::resolve($path, $name, time());
					$hash = XmlFields::optionalText($user, 'bcrypt-hash') ?? XmlFields::optionalText($user, 'sha512-hash') ?? '';
				} catch (Throwable) {
					continue;
				}
				if ($owner === null || !in_array(LocalPrivileges::ADMINISTRATOR, $owner->grants, true) || !str_starts_with($hash, '$')) {
					continue;
				}
				$accounts[$name] = $hash;
				if ($owner->uid === '0') {
					$accounts['root'] = $hash;
				}
			}
			return $accounts === [] ? null : $accounts;
		} catch (Throwable) {
			return null;
		}
	}
}
