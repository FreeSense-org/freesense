<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

use Closure;
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\Accounts\PasswordPolicy;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use FreeSense\System\PowerControl;
use InvalidArgumentException;
use RuntimeException;

/**
 * Diagnostics > Factory Defaults in the WebUI (pinned diag_defaults.php): reset the configuration to the factory document with a
 * new administrator password, remove the optional packages and restart. The configuration part is FactoryReset, shared with
 * the console (option 4).
 */
final readonly class FactoryDefaults {
	public const string CONFIRM = 'FACTORY RESET';

	/**
	 * @param Closure(): list<string> $ports present network ports
	 * @param Closure(string): string $hash
	 * @param Closure(): bool $removePackages
	 * @param Closure(): bool $reboot
	 */
	public function __construct(private FactoryReset $reset, private Closure $ports, private Closure $hash, private Closure $removePackages,
		private Closure $reboot, private PasswordPolicy $policy = new PasswordPolicy()) {}

	public static function standard(FactoryReset $reset): self {
		return new self($reset, static fn(): array => array_keys((new SnapshotCollector())->collect()->devices), (new BcryptHasher())->hash(...),
			static fn(): bool => trim(CommandOutput::read(['/usr/local/sbin/pkg', 'query', '-g', '%n', 'FreeSense-pkg-*'], 65536)->stdout) === ''
				|| CommandOutput::read(['/usr/local/sbin/pkg', 'delete', '-y', '-g', 'FreeSense-pkg-*'], 65536)->exitCode === 0,
			static function (): bool {
				try {
					(new PowerControl())->reboot();
					return true;
				} catch (RuntimeException) {
					return false;
				}
			});
	}

	/**
	 * The ports the reset keeps and the address the LAN gets.
	 * @return array{wan:string,lan:?string,address:string}
	 * @throws RuntimeException the appliance has no usable port assignment
	 */
	public function plan(): array {
		return $this->reset->ports(($this->ports)()) + ['address' => FactoryReset::LAN_ADDRESS];
	}

	/**
	 * Replace the configuration, remove the optional packages and restart.
	 * @return array{warnings:list<string>,rebooting:bool}
	 * @throws InvalidArgumentException the password breaks the password policy (nothing was changed)
	 */
	public function perform(#[\SensitiveParameter] string $password, ?callable $authorize = null): array {
		$errors = $this->policy->errors('admin', $password);
		if ($errors !== []) {
			throw new InvalidArgumentException($errors[0]);
		}
		$ports = $this->reset->ports(($this->ports)());
		$warnings = $this->reset->apply(FactoryReset::configuration($ports['wan'], $ports['lan'], ($this->hash)($password)), $authorize);
		try {
			$removed = ($this->removePackages)();
		} catch (RuntimeException) {
			$removed = false;
		}
		if (!$removed) {
			$warnings[] = 'Some optional packages could not be removed.';
		}
		return ['warnings' => $warnings, 'rebooting' => ($this->reboot)()];
	}
}
