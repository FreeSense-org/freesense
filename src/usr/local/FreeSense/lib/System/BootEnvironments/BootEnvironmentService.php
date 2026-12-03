<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use DomainException;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use RuntimeException;
use UnexpectedValueException;

/**
 * System > Boot Environments: lists and changes ZFS boot environments through `/sbin/bectl` with fixed argument vectors.
 * Destructive changes are refused for the running environment and for any environment a later boot would use, and every
 * change is checked against a fresh list afterwards. A system without ZFS (or without boot environments) lists nothing.
 */
final readonly class BootEnvironmentService {
	public const string BECTL = '/sbin/bectl';
	public const string ACTIVATE_NEXT = 'next';
	public const string ACTIVATE_ONCE = 'once';
	public const string ACTIVATE_CANCEL_ONCE = 'cancel-once';
	public const array ACTIVATION_MODES = [self::ACTIVATE_NEXT, self::ACTIVATE_ONCE, self::ACTIVATE_CANCEL_ONCE];

	/** @param Closure(list<string>,int):CommandOutput $command */
	public function __construct(private Closure $command, private BectlListParser $parser = new BectlListParser()) {}

	/**
	 * bectl loads the ZFS module when /dev/zfs is missing, which a UFS installation never needs (and which prints the ZFS
	 * version on its console). A root on ZFS has the module loaded by the loader, so only that case reaches bectl.
	 */
	public static function standard(string $zfsDevice = '/dev/zfs'): self {
		return new self(static fn(array $argv, int $limit): CommandOutput => file_exists($zfsDevice)
			? CommandOutput::read($argv, $limit) : throw new RuntimeException('This system has no ZFS.'));
	}

	/**
	 * @return list<BootEnvironment>|null null when boot environments are not available: bectl is missing or cannot read a ZFS root
	 * @throws RuntimeException when bectl answered with something unreadable
	 */
	public function environments(): ?array {
		try {
			$result = ($this->command)([self::BECTL, 'list', '-H'], 65536);
		} catch (RuntimeException) {
			return null;
		}
		if ($result->exitCode !== 0) {
			return null;
		}
		try {
			return $this->parser->parse($result->stdout);
		} catch (UnexpectedValueException $error) {
			throw new RuntimeException($error->getMessage(), 0, $error);
		}
	}

	/** Why the environment cannot be destroyed, or null when it can. */
	public function destroyRefusal(BootEnvironment $environment): ?string {
		return match (true) {
			$environment->activeNow => 'The running boot environment cannot be destroyed.',
			$environment->activeReboot || $environment->activeOnce => 'This boot environment is set for a later boot. Activate another one first.',
			default => null,
		};
	}

	/** Why the environment cannot be renamed, or null when it can. */
	public function renameRefusal(BootEnvironment $environment): ?string {
		return $environment->activeNow ? 'The running boot environment cannot be renamed.' : null;
	}

	/**
	 * Create a boot environment as a clone of $source, or of the running one when $source is empty. The clone is recursive
	 * (`-r`): the installer keeps the configuration (`cf`) and the package database as datasets inside the environment, and a
	 * plain clone would boot without them.
	 */
	public function create(string $name, string $source = ''): void {
		$new = BootEnvironmentName::fromInput('name', $name);
		$list = $this->available();
		$this->mustBeAbsent($list, $new->value);
		$argv = [self::BECTL, 'create', '-r'];
		if ($source !== '') {
			$from = BootEnvironmentName::fromInput('source', $source);
			$this->find($list, $from->value, 'source');
			array_push($argv, '-e', $from->value);
		}
		$argv[] = $new->value;
		$this->run($argv, 'The boot environment could not be created.');
		$this->verify(fn(array $after) => $this->has($after, $new->value));
	}

	public function rename(string $name, string $newName): void {
		$old = BootEnvironmentName::fromInput('name', $name);
		$new = BootEnvironmentName::fromInput('newName', $newName);
		$list = $this->available();
		$environment = $this->find($list, $old->value, 'name');
		if (($refusal = $this->renameRefusal($environment)) !== null) {
			throw new DomainException($refusal);
		}
		if ($old->value === $new->value) {
			throw new InvalidField('newName', 'Enter a different name.');
		}
		$this->mustBeAbsent($list, $new->value, 'newName');
		$this->run([self::BECTL, 'rename', $old->value, $new->value], 'The boot environment could not be renamed.');
		$this->verify(fn(array $after) => $this->has($after, $new->value) && !$this->has($after, $old->value));
	}

	/** @param string $mode one of ACTIVATION_MODES */
	public function activate(string $name, string $mode): void {
		$be = BootEnvironmentName::fromInput('name', $name);
		if (!in_array($mode, self::ACTIVATION_MODES, true)) {
			throw new InvalidField('mode', 'Choose how to activate the boot environment.');
		}
		$this->find($this->available(), $be->value, 'name');
		$flags = match ($mode) {
			self::ACTIVATE_NEXT => [], self::ACTIVATE_ONCE => ['-t'], default => ['-T'],
		};
		$this->run([self::BECTL, 'activate', ...$flags, $be->value], 'The boot environment could not be activated.');
		$this->verify(function (array $after) use ($be, $mode): bool {
			$now = $this->find($after, $be->value, 'name');
			return match ($mode) {
				self::ACTIVATE_NEXT => $now->activeReboot && !$now->activeOnce,
				self::ACTIVATE_ONCE => $now->activeOnce,
				default => !$now->activeOnce,
			};
		});
	}

	public function destroy(string $name): void {
		$be = BootEnvironmentName::fromInput('name', $name);
		$environment = $this->find($this->available(), $be->value, 'name');
		if (($refusal = $this->destroyRefusal($environment)) !== null) {
			throw new DomainException($refusal);
		}
		$this->run([self::BECTL, 'destroy', '-o', $be->value], 'The boot environment could not be destroyed.');
		$this->verify(fn(array $after) => !$this->has($after, $be->value));
	}

	/** Mount an environment that no boot uses right now (with its child datasets) at an existing empty directory. */
	public function mount(string $name, string $directory): void {
		$be = BootEnvironmentName::fromInput('name', $name);
		if (preg_match('#\A/[A-Za-z0-9/._-]{1,200}\z#', $directory) !== 1 || str_contains($directory, '..')) {
			throw new \InvalidArgumentException('The mount point is an absolute plain path.');
		}
		if ($this->find($this->available(), $be->value, 'name')->activeNow) {
			throw new DomainException('The running boot environment is already mounted.');
		}
		$this->run([self::BECTL, 'mount', $be->value, $directory], 'The boot environment could not be mounted.');
	}

	/** Unmount an environment mounted by mount(); `force` unmounts busy file systems too. */
	public function unmount(string $name, bool $force = false): void {
		$be = BootEnvironmentName::fromInput('name', $name);
		$this->run([self::BECTL, 'umount', ...($force ? ['-f'] : []), $be->value], 'The boot environment could not be unmounted.');
	}

	/** @return list<BootEnvironment> */
	private function available(): array {
		return $this->environments() ?? throw new DomainException('Boot environments need ZFS.');
	}

	/** @param list<BootEnvironment> $list */
	private function has(array $list, string $name): bool {
		foreach ($list as $environment) {
			if ($environment->name === $name) {
				return true;
			}
		}
		return false;
	}

	/** @param list<BootEnvironment> $list */
	private function find(array $list, string $name, string $field): BootEnvironment {
		foreach ($list as $environment) {
			if ($environment->name === $name) {
				return $environment;
			}
		}
		throw new InvalidField($field, 'That boot environment does not exist.');
	}

	/** @param list<BootEnvironment> $list */
	private function mustBeAbsent(array $list, string $name, string $field = 'name'): void {
		if ($this->has($list, $name)) {
			throw new InvalidField($field, 'A boot environment with this name already exists.');
		}
	}

	/** @param list<string> $argv */
	private function run(array $argv, string $failure): void {
		try {
			$result = ($this->command)($argv, 4096);
		} catch (RuntimeException) {
			throw new RuntimeException($failure);
		}
		if ($result->exitCode !== 0) {
			throw new RuntimeException($failure);
		}
	}

	/** @param Closure(list<BootEnvironment>):bool $check */
	private function verify(Closure $check): void {
		try {
			$after = $this->environments();
			$confirmed = $after !== null && $check($after);
		} catch (RuntimeException|InvalidField) {
			$confirmed = false;
		}
		if (!$confirmed) {
			throw new RuntimeException('The change could not be confirmed. Check the list.');
		}
	}
}
