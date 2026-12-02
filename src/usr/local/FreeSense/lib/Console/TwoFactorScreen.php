<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use DOMDocument;
use FreeSense\Auth\TwoFactor\TwoFactor;
use FreeSense\Auth\TwoFactor\TwoFactorAccounts;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Ssh\SshTwoFactorService;
use Throwable;

/**
 * Console key T: the way back in when a phone is lost or the clock is wrong. The physical console never asks for a second
 * factor; here the operator turns two-factor authentication off for one user, together with every requirement that
 * would make that user enrol again at the next sign-in. Only the physical console reaches it (the caller checks).
 */
final readonly class TwoFactorScreen {
	public const string CONFIRM = 'DISABLE';

	public function __construct(private ConfigurationStore $store, private ?SshTwoFactorService $ssh = null, private ConsoleText $text = new ConsoleText()) {}

	/** @return list<string> the users who have it on or must set it up */
	public function users(): array {
		try {
			$all = (new TwoFactorAccounts($this->store->document()))->all();
		} catch (Throwable) {
			return [];
		}
		return array_map(strval(...), array_keys(array_filter($all, static fn(array $user): bool => $user['enrolled'] || $user['required'])));
	}

	/** @param Closure(string):?string $ask */
	public function run(Closure $ask): string {
		$t = $this->text;
		$users = $this->users();
		if ($users === []) return $t->t('No user has two-factor authentication.');
		$lines = [$t->t('Turn off two-factor authentication')];
		foreach ($users as $index => $name) $lines[] = ($index + 1) . '  ' . $name;
		$reply = $ask(implode("\n", $lines) . "\n" . $t->t('Enter a number. An empty line cancels.'));
		if ($reply === null || !ctype_digit($reply) || !isset($users[(int)$reply - 1])) return $t->t('Cancelled. Nothing was changed.');
		$user = $users[(int)$reply - 1];
		$accounts = new TwoFactorAccounts($this->store->document());
		$groups = $accounts->requiringGroups($user);
		$warning = $groups === [] ? '' : "\n" . $t->plural('It also removes the requirement from the groups {groups} for all their members.', count($groups), ['groups' => implode(', ', $groups)],
			'It also removes the requirement from the group {groups} for all its members.');
		if ($ask($t->t('Turn off two-factor authentication for "{user}".', ['user' => $user]) . $warning . "\n" . $t->t('Type {word} to continue. Anything else cancels.', ['word' => self::CONFIRM])) !== self::CONFIRM) {
			return $t->t('Cancelled. Nothing was changed.');
		}
		$factors = new TwoFactor($this->store->directory);
		$this->store->editDocument(static function (DOMDocument $document) use ($factors, $user): void {
			$accounts = new TwoFactorAccounts($document);
			$groups = $accounts->requiringGroups($user);
			$factors->disable($document, $user);
			$accounts->mark('user', $user, false);
			foreach ($groups as $group) $accounts->mark('group', $group, false);
		});
		$failed = ($this->ssh ?? SshTwoFactorService::standard())?->tryApply($this->store);
		return $t->t('Two-factor authentication is off for "{user}". The password alone signs in.', ['user' => $user]) . ($failed === null ? '' : ' ' . $t->message($failed));
	}
}
