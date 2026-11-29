<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\Accounts\PasswordPolicy;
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
		private Closure $reboot, private PasswordPolicy $policy = new PasswordPolicy()) {}

	public static function standard(FactoryReset $reset, Closure $ports, Closure $command): self {
		return new self($reset, $ports, (new BcryptHasher())->hash(...),
			static fn(): bool => trim($command(['/usr/local/sbin/pkg', 'query', '-g', '%n', 'FreeSense-pkg-*'])->stdout) === ''
				|| $command(['/usr/local/sbin/pkg', 'delete', '-y', '-g', 'FreeSense-pkg-*'])->exitCode === 0,
			static fn(): bool => $command(['/sbin/shutdown', '-r', 'now'])->exitCode === 0);
	}

	public function run(Closure $ask, Closure $askHidden): string {
		try {
			$ports = $this->reset->ports(($this->ports)());
		} catch (RuntimeException $error) {
			return $error->getMessage();
		}
		$answer = $ask("Reset to factory defaults\n"
			. "All settings, users, keys and optional packages are removed and the firewall reboots.\n"
			. ($ports['lan'] === null ? "Afterwards: single interface {$ports['wan']} by DHCP, WebUI from private networks, user \"admin\".\n"
				: "Afterwards: WAN {$ports['wan']} by DHCP, LAN {$ports['lan']} " . FactoryReset::LAN_ADDRESS . "/24 with DHCP, user \"admin\".\n")
			. 'Type ' . self::CONFIRM . ' to continue. Anything else cancels.');
		if ($answer !== self::CONFIRM) {
			return 'Factory reset cancelled. Nothing was changed.';
		}
		$password = $askHidden("Choose the new password of \"admin\". Input is hidden. An empty line cancels.\nNew password:");
		if ($password === null || $password === '') {
			return 'Factory reset cancelled. Nothing was changed.';
		}
		if (($errors = $this->policy->errors('admin', $password)) !== []) {
			return implode(' ', $errors) . ' Nothing was changed.';
		}
		if ($askHidden('Repeat the password:') !== $password) {
			return 'The passwords do not match. Nothing was changed.';
		}
		try {
			$warnings = $this->reset->apply(FactoryReset::configuration($ports['wan'], $ports['lan'], ($this->hash)($password)));
		} catch (Throwable) {
			return 'The factory reset failed. Nothing was changed.';
		}
		if (!($this->removePackages)()) {
			$warnings[] = 'Some optional packages could not be removed.';
		}
		$restarting = ($this->reboot)();
		return 'Factory defaults are saved. ' . ($restarting ? 'The firewall is rebooting.' : 'Reboot the firewall now.')
			. implode('', array_map(static fn(string $warning): string => "\nWARNING: " . $warning, $warnings));
	}
}
