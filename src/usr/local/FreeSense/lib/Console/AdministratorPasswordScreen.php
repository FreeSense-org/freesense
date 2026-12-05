<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\AdministratorAccount;
use FreeSense\Config\ChangeAttribution;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Validation\InvalidField;
use Throwable;

/**
 * Console option 18: set the administrator password at first boot, or reset it later. The physical console and the
 * administrator's own session reach it (ConsoleSession). The password is read hidden, twice, checked by the account
 * service's policy and hashed there; it is never part of a message, an exception text or a log.
 */
final readonly class AdministratorPasswordScreen {
	public const string RESET = 'RESET ADMINISTRATOR PASSWORD';
	public const int ATTEMPTS = 3;

	/** @param ?Closure(): bool $firstPassword starts what waits for an administrator password (the WebUI); true when it did */
	public function __construct(private ConfigurationStore $store, private AccountService $accounts, private string $uid = '0',
		private ?Closure $firstPassword = null, private ConsoleText $text = new ConsoleText()) {}

	/** @return string set | locked | disabled | missing | unknown */
	public function state(): string {
		try {
			return AdministratorAccount::state($this->store->document(), $this->uid);
		} catch (Throwable) {
			return 'unknown';
		}
	}

	/** True while no usable administrator password exists. */
	public function needsPassword(): bool {
		return in_array($this->state(), ['locked', 'missing'], true);
	}

	/** The first-boot screen. An empty line skips it; option 18 offers it again. */
	public function firstBoot(Closure $ask, Closure $askHidden): string {
		$name = $this->name();
		$t = $this->text;
		$intro = $t->t('Set the administrator password') . "\n"
			. $t->t('The WebUI and the console login have no password yet. Choose one for the user "{name}".', ['name' => $name]) . "\n"
			. $t->t('It must be at least 8 characters and at most 72 bytes. Input is hidden. An empty line skips this step.');
		return $this->collect($askHidden, $intro);
	}

	/** Later recovery: exact confirmation, then the same entry. Keys and sessions of the administrator end. */
	public function recover(Closure $ask, Closure $askHidden): string {
		if ($this->needsPassword()) {
			return $this->firstBoot($ask, $askHidden);
		}
		$name = $this->name();
		$t = $this->text;
		$answer = $ask($t->t('Reset the administrator password') . "\n"
			. $t->t('The user "{name}" gets a new password. Every session key and API key of "{name}" is revoked, a disabled or expired account is enabled again and the change applies to the console login too.', ['name' => $name])
			. "\n" . $t->t('Type {word} to continue. Anything else cancels.', ['word' => self::RESET]));
		if ($answer !== self::RESET) {
			return $t->t('Password reset cancelled.');
		}
		return $this->collect($askHidden, $t->t('Enter the new password for "{name}". Input is hidden. An empty line cancels.', ['name' => $name]));
	}

	private function collect(Closure $askHidden, string $intro): string {
		$t = $this->text;
		$say = $intro;
		$first = $this->needsPassword();
		for ($try = 1; $try <= self::ATTEMPTS; $try++) {
			$password = $askHidden($say . "\n" . $t->t('New password:'));
			if ($password === null) {
				return $t->t('Input was not accepted. The administrator password is unchanged.');
			}
			if ($password === '') {
				return $t->t('Cancelled. The administrator password is unchanged.');
			}
			if ($askHidden($t->t('Repeat the password:')) !== $password) {
				$say = $t->t('The passwords do not match. Try again, or enter an empty line to cancel.');
				continue;
			}
			try {
				ChangeAttribution::asLocal('console', $first ? 'Set the administrator password' : 'Reset the administrator password',
					fn() => $this->accounts->resetAdministratorPassword($password, $this->uid));
			} catch (InvalidField $error) {
				$say = $t->message($error->getMessage()) . ' ' . $t->t('Try again, or enter an empty line to cancel.');
				continue;
			} catch (Throwable) {
				return $t->t('The administrator password could not be set. The configuration and the system accounts are unchanged.');
			}
			return $t->t('The administrator password is set. Sign in to the WebUI as "{name}".', ['name' => $this->name()]) . ($first ? $this->start() : '');
		}
		return $t->t('Too many attempts. The administrator password is unchanged.');
	}

	private function start(): string {
		if ($this->firstPassword === null) {
			return '';
		}
		try {
			$started = ($this->firstPassword)();
		} catch (Throwable) {
			$started = false;
		}
		return $started ? '' : ' ' . $this->text->t('The WebUI did not start; use Restart WebUI (11).');
	}

	private function name(): string {
		try {
			return AdministratorAccount::name($this->store->document(), $this->uid);
		} catch (Throwable) {
			return 'admin';
		}
	}
}
