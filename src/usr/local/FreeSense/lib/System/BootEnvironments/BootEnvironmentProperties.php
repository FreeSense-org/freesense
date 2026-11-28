<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/**
 * The FreeSense metadata of each boot environment, kept as ZFS user properties `freesense:<key>` on the environment's dataset, as
 * 1.2's freesense-be did: origin (automatic or manual), health (preparing, pending, healthy, failed, manual), rollback (the
 * environment to return to), version, created, lastboot, verifydeadline (seconds), rollbackattempted, description, and the 2.0
 * addition announced (the rollback notice was raised). Every call is a fixed `/sbin/zfs` argument vector.
 */
final readonly class BootEnvironmentProperties {
	public const string ZFS = '/sbin/zfs';
	public const array KEYS = ['origin', 'health', 'rollback', 'version', 'created', 'lastboot', 'verifydeadline', 'rollbackattempted', 'description', 'announced'];
	public const int MAX_VALUE_BYTES = 256;

	/** @param Closure(list<string>,int):CommandOutput $command */
	public function __construct(private Closure $command) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...));
	}

	/** The parent dataset of the boot environments (`pool/ROOT`), from the dataset mounted at /, or null without a ZFS root. */
	public function root(): ?string {
		try {
			$result = ($this->command)([self::ZFS, 'list', '-H', '-o', 'name', '/'], 4096);
		} catch (RuntimeException) {
			return null;
		}
		$dataset = trim($result->stdout);
		if ($result->exitCode !== 0 || preg_match('#\A([A-Za-z0-9][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_.:-]+)*)/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z#', $dataset, $match) !== 1) {
			return null;
		}
		return $match[1];
	}

	/**
	 * The locally set properties of every boot environment: name => key => value. Unknown keys and child datasets are left out.
	 * @return array<string,array<string,string>>
	 */
	public function all(): array {
		$root = $this->root();
		if ($root === null) {
			return [];
		}
		$names = implode(',', array_map(static fn(string $key): string => 'freesense:' . $key, self::KEYS));
		try {
			$result = ($this->command)([self::ZFS, 'get', '-H', '-p', '-r', '-d', '1', '-s', 'local', '-o', 'name,property,value', $names, $root], 262144);
		} catch (RuntimeException) {
			return [];
		}
		if ($result->exitCode !== 0) {
			return [];
		}
		$found = [];
		foreach (preg_split('/\R/', $result->stdout) ?: [] as $line) {
			$fields = explode("\t", $line, 3);
			if (count($fields) !== 3 || !str_starts_with($fields[0], $root . '/') || !str_starts_with($fields[1], 'freesense:')) {
				continue;
			}
			$name = substr($fields[0], strlen($root) + 1);
			$key = substr($fields[1], strlen('freesense:'));
			if (BootEnvironmentName::accepts($name) && in_array($key, self::KEYS, true) && $fields[2] !== '-' && self::printable($fields[2])) {
				$found[$name][$key] = $fields[2];
			}
		}
		return $found;
	}

	/** @return array<string,string> the properties of one environment */
	public function of(string $name): array {
		return $this->all()[$name] ?? [];
	}

	/** @throws RuntimeException when zfs refuses */
	public function set(string $name, string $key, string $value): void {
		$this->run([self::ZFS, 'set', 'freesense:' . $this->key($key) . '=' . $this->value($value), $this->dataset($name)]);
	}

	/** Remove a property again (it then reads as absent). */
	public function clear(string $name, string $key): void {
		$this->run([self::ZFS, 'inherit', 'freesense:' . $this->key($key), $this->dataset($name)]);
	}

	private function dataset(string $name): string {
		if (!BootEnvironmentName::accepts($name)) {
			throw new InvalidArgumentException('Invalid boot environment name.');
		}
		return ($this->root() ?? throw new RuntimeException('Boot environments need ZFS.')) . '/' . $name;
	}

	private function key(string $key): string {
		return in_array($key, self::KEYS, true) ? $key : throw new InvalidArgumentException('Unknown boot environment property.');
	}

	private function value(string $value): string {
		return $value !== '' && strlen($value) <= self::MAX_VALUE_BYTES && self::printable($value) ? $value
			: throw new InvalidArgumentException('A boot environment property is printable text of at most 256 bytes.');
	}

	private static function printable(string $value): bool {
		return preg_match('/\A[^\x00-\x1f\x7f]*\z/u', $value) === 1;
	}

	/** @param list<string> $argv */
	private function run(array $argv): void {
		try {
			$result = ($this->command)($argv, 4096);
		} catch (RuntimeException) {
			throw new RuntimeException('The boot environment metadata could not be changed.');
		}
		if ($result->exitCode !== 0) {
			throw new RuntimeException('The boot environment metadata could not be changed.');
		}
	}
}
