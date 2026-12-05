<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\Accounts\PasswordPolicy;
use FreeSense\Config\ChangeAttribution;
use FreeSense\Config\FactoryReset;
use RuntimeException;
use Throwable;

/**
 * Console option 4. Nothing changes before the exact confirmation and a new administrator password; after the reset the
 * optional packages are removed (as 1.2 did) and the firewall reboots.
 */
final readonly class FactoryResetScreen {
	public const string CONFIRM = 'FACTORY RESET';

	/**
	 * @param Closure(): list<string> $ports present network ports
	 * @param Closure(string): string $hash
	 * @param Closure(): bool $removePackages
	 * @param Closure(): bool $reboot
	 */
	public function __construct(private FactoryReset $reset, private Closure $ports, private Closure $hash, private Closure $removePackages,
		private Closure $reboot, private PasswordPolicy $policy = new PasswordPolicy(), private ConsoleText $text = new ConsoleText()) {}

	public static function standard(FactoryReset $reset, Closure $ports, Closure $command, ConsoleText $text = new ConsoleText()): self {
		return new self($reset, $ports, (new BcryptHasher())->hash(...),
			static fn(): bool => trim($command(['/usr/local/sbin/pkg', 'query', '-g', '%n', 'FreeSense-pkg-*'])->stdout) === ''
				|| $command(['/usr/local/sbin/pkg', 'delete', '-y', '-g', 'FreeSense-pkg-*'])->exitCode === 0,
			static fn(): bool => $command(['/sbin/shutdown', '-r', 'now'])->exitCode === 0, text: $text);
	}

	public function run(Closure $ask, Closure $askHidden): string {
		$t = $this->text;
		try {
			$ports = $this->reset->ports(($this->ports)());
		} catch (RuntimeException $error) {
			return $t->message($error->getMessage());
		}
		$answer = $ask($t->t('Reset to factory defaults') . "\n"
			. $t->t('All settings, users, keys and optional packages are removed and the firewall reboots.') . "\n"
			. ($ports['lan'] === null ? $t->t('Afterwards: single interface {wan} by DHCP, WebUI from private networks, user "admin".', ['wan' => $ports['wan']])
				: $t->t('Afterwards: WAN {wan} by DHCP, LAN {lan} {address}/24 with DHCP, user "admin".', ['wan' => $ports['wan'], 'lan' => $ports['lan'], 'address' => FactoryReset::LAN_ADDRESS])) . "\n"
			. $t->t('Type {word} to continue. Anything else cancels.', ['word' => self::CONFIRM]));
		if ($answer !== self::CONFIRM) {
			return $t->t('Factory reset cancelled. Nothing was changed.');
		}
		$password = $askHidden($t->t('Choose the new password of "admin". Input is hidden. An empty line cancels.') . "\n" . $t->t('New password:'));
		if ($password === null || $password === '') {
			return $t->t('Factory reset cancelled. Nothing was changed.');
		}
		if (($errors = $this->policy->errors('admin', $password)) !== []) {
			return implode(' ', array_map($t->message(...), $errors)) . ' ' . $t->t('Nothing was changed.');
		}
		if ($askHidden($t->t('Repeat the password:')) !== $password) {
			return $t->t('The passwords do not match. Nothing was changed.');
		}
		try {
			$warnings = ChangeAttribution::asLocal('console', 'Factory reset',
				fn(): array => $this->reset->apply(FactoryReset::configuration($ports['wan'], $ports['lan'], ($this->hash)($password))));
		} catch (Throwable) {
			return $t->t('The factory reset failed. Nothing was changed.');
		}
		if (!($this->removePackages)()) {
			$warnings[] = $t->t('Some optional packages could not be removed.');
		}
		$restarting = ($this->reboot)();
		return $t->t('Factory defaults are saved.') . ' ' . ($restarting ? $t->t('The firewall is rebooting.') : $t->t('Reboot the firewall now.'))
			. implode('', array_map(static fn(string $warning): string => "\n" . $t->t('WARNING: {text}', ['text' => $t->message($warning)]), $warnings));
	}
}
