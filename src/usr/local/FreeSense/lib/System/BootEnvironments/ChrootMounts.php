<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\SystemRepositories;
use RuntimeException;

/**
 * What `pkg -c <mounted clone>` needs inside the chroot, as 1.2's `pkg --chroot` upgrade had it: devfs on `<root>/dev` (package
 * scripts use /dev/null and friends) and every enabled `file://` system repository read-only at the same path inside the clone (a
 * repository on a medium or under the shared /var/db is not part of the boot environment). https repositories need nothing: the clone
 * carries resolv.conf and the CA bundle. Mounts are fixed argument vectors and are always taken down in reverse order.
 */
final readonly class ChrootMounts {
	public const string MOUNT = '/sbin/mount';
	public const string UMOUNT = '/sbin/umount';
	private const string PLAIN_PATH = '#\A/[A-Za-z0-9._/-]{1,200}\z#';

	/** @param Closure(list<string>,int):CommandOutput $command */
	public function __construct(private Closure $command, private SystemRepositories $repositories) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...), new SystemRepositories());
	}

	/**
	 * The local directories the chroot must see: one per enabled `file:///` system repository, outside the clone itself.
	 * @return list<string>
	 */
	public function repositoryDirectories(): array {
		$found = [];
		foreach ($this->repositories->all() as $repository) {
			if (!$repository['enabled'] || preg_match('#\Afile://(/[^?\#]*)\z#', $repository['url'], $match) !== 1) {
				continue;
			}
			$path = rtrim($match[1], '/');
			if (preg_match(self::PLAIN_PATH, $path) === 1 && !str_contains($path, '..') && !in_array($path, $found, true)) {
				$found[] = $path;
			}
		}
		sort($found);
		return $found;
	}

	/**
	 * The directories package scripts write to that a mounted clone lacks: `/var` is a dataset of its own whose `run` and `tmp` are
	 * made at boot (ldconfig in a post-install script writes its hints file to /var/run first).
	 * @throws RuntimeException
	 */
	private function prepareScratch(string $root): void {
		foreach (['/var/run' => 0755, '/var/tmp' => 01777] as $path => $mode) {
			if (!is_dir($root . $path) && !@mkdir($root . $path, $mode, true) && !is_dir($root . $path)) {
				throw new RuntimeException('Cannot prepare the update boot environment for package scripts.');
			}
			if (!is_link($root . $path)) {
				@chmod($root . $path, $mode);
			}
		}
	}

	/**
	 * Mount devfs and the file repositories under $root, plus any extra read-only directories the caller needs there (the repositories of a
	 * recovery set). On a failure everything mounted so far is taken down again.
	 * @param list<string> $extra plain absolute directories
	 * @return list<string> the mount points, in mount order, for detach()
	 * @throws RuntimeException
	 */
	public function attach(string $root, array $extra = []): array {
		if (preg_match(self::PLAIN_PATH, $root) !== 1 || str_contains($root, '..')) {
			throw new \InvalidArgumentException('The chroot is an absolute plain path.');
		}
		foreach ($extra as $path) {
			if (preg_match(self::PLAIN_PATH, $path) !== 1 || str_contains($path, '..')) {
				throw new \InvalidArgumentException('A chroot directory is an absolute plain path.');
			}
		}
		$this->prepareScratch($root);
		$mounted = [];
		try {
			$this->mount([self::MOUNT, '-t', 'devfs', 'devfs', $root . '/dev'], $root . '/dev', $mounted);
			foreach (array_values(array_unique([...$this->repositoryDirectories(), ...$extra])) as $path) {
				if (str_starts_with($path . '/', $root . '/') || !is_dir($path)) {
					continue;
				}
				$target = $root . $path;
				if (!is_dir($target) && !@mkdir($target, 0755, true) && !is_dir($target)) {
					throw new RuntimeException('Cannot prepare the repository inside the update boot environment.');
				}
				$this->mount([self::MOUNT, '-t', 'nullfs', '-o', 'ro', $path, $target], $target, $mounted);
			}
		} catch (RuntimeException $error) {
			$this->detach($mounted);
			throw $error;
		}
		return $mounted;
	}

	/** @param list<string> $mounted the result of attach(); unmounted newest first, forced when busy */
	public function detach(array $mounted): void {
		foreach (array_reverse($mounted) as $target) {
			$result = $this->run([self::UMOUNT, $target]);
			if ($result?->exitCode !== 0) {
				$this->run([self::UMOUNT, '-f', $target]);
			}
		}
	}

	/** @param list<string> $argv @param list<string> $mounted */
	private function mount(array $argv, string $target, array &$mounted): void {
		if ($this->run($argv)?->exitCode !== 0) {
			throw new RuntimeException('Cannot prepare ' . $target . ' for the package scripts of the update.');
		}
		$mounted[] = $target;
	}

	/** @param list<string> $argv */
	private function run(array $argv): ?CommandOutput {
		try {
			return ($this->command)($argv, 4096);
		} catch (RuntimeException) {
			return null;
		}
	}
}
