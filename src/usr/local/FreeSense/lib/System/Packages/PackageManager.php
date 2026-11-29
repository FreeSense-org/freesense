<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

use DomainException;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * System > Package Manager: decides what an administrator may ask pkg to do and starts it as the one background job. Every
 * operation names a package that passes the name rules and a repository that is configured and enabled (a FreeSense system
 * repository, an enabled custom repository, or the FreeBSD repository when switched on); pkg itself verifies each repository's
 * signature by the configuration written for it. pkg's own plan is read first (`-n`) and a custom repository's plan is held to
 * `PackageGuard`: it may add packages, never change or remove one the system relies on. System packages (anything that is neither
 * optional nor from a custom repository) change only through System Update.
 */
final readonly class PackageManager {
	public const array OPERATIONS = ['install', 'reinstall', 'upgrade', 'remove'];

	public function __construct(private PackageCatalog $catalog, private PackageJob $job, private SystemRepositories $system,
		private PackageRepositoryFiles $files, private PackageGuard $guard = new PackageGuard()) {}

	public static function standard(): self {
		return new self(PackageCatalog::standard(), PackageJob::standard(), new SystemRepositories(), new PackageRepositoryFiles());
	}

	public function job(): PackageJob {
		return $this->job;
	}

	public function catalog(): PackageCatalog {
		return $this->catalog;
	}

	public function files(): PackageRepositoryFiles {
		return $this->files;
	}

	public function systemRepositories(): SystemRepositories {
		return $this->system;
	}

	/** The repositories pkg may use: system repositories first, then the enabled custom ones in priority order, then FreeBSD. @return list<string> */
	public function sources(PackageRepositories $repos): array {
		$names = $this->system->names();
		foreach ($repos->all() as $repo) {
			if ($repo->enable) {
				$names[] = $repo->name;
			}
		}
		if ($repos->freebsdEnabled()) {
			$names[] = PackageRepository::FREEBSD;
		}
		return $names;
	}

	/** Whether a repository is not one of FreeSense's. */
	public static function foreign(string $repository): bool {
		return $repository !== '' && !str_starts_with($repository, 'FreeSense');
	}

	/** optional (a FreeSense Optional Package), custom (from another repository) or system. */
	public static function kind(string $name, string $repository): string {
		return PackageGuard::optional($name) ? 'optional' : (self::foreign($repository) ? 'custom' : 'system');
	}

	/**
	 * The installed packages with their kind and what the administrator may do; null when pkg is not available on this system.
	 * @return list<array<string,mixed>>|null
	 */
	public function installed(): ?array {
		try {
			$rows = $this->catalog->installed();
		} catch (RuntimeException) {
			return null;
		}
		return array_map(static function (array $row): array {
			$kind = self::kind($row['name'], $row['repository']);
			$managed = $kind !== 'system';
			return $row + ['kind' => $kind, 'canReinstall' => $managed && $row['status'] !== 'not_in_repository', 'canUpgrade' => $managed && $row['status'] === 'update',
				'canRemove' => $managed];
		}, $rows);
	}

	/**
	 * What the operation would do and whether it is allowed, without changing anything.
	 * @return array{plan:array<string,mixed>,reasons:list<string>,ok:bool,argv:list<string>,repository:string}
	 * @throws InvalidField|DomainException
	 */
	public function review(string $operation, string $name, string $repository, PackageRepositories $repos): array {
		if (!in_array($operation, self::OPERATIONS, true)) {
			throw new InvalidField('operation', 'Unknown package operation.');
		}
		if (!PackageGuard::nameValid($name)) {
			throw new InvalidField('name', 'Invalid package name.');
		}
		try {
			$origin = $this->catalog->origins();
		} catch (RuntimeException) {
			throw new DomainException('The package tools are not available on this system.');
		}
		$sources = $this->sources($repos);
		$foreign = array_values(array_unique([...array_filter($sources, self::foreign(...)), ...array_filter(array_values($origin), self::foreign(...))]));
		if ($operation === 'install') {
			if (isset($origin[$name])) {
				throw new DomainException("$name is already installed.");
			}
			$source = $this->source($repository, $sources);
			$arguments = ['install', '-y', '-r', $source, $name];
			$dry = ['install', '-n', '-r', $source, $name];
			$custom = self::foreign($source);
		} elseif ($operation === 'remove') {
			$source = $origin[$name] ?? '';
			// An Optional Package takes the programs that were installed for it along, and nothing else.
			$orphans = PackageGuard::optional($name) ? $this->catalog->orphans($name) : [];
			$arguments = ['delete', '-y', $name, ...$orphans];
			$dry = ['delete', '-n', $name, ...$orphans];
			$custom = true;
		} else {
			if (!isset($origin[$name])) {
				throw new DomainException("$name is not installed.");
			}
			if (self::kind($name, $origin[$name]) === 'system') {
				throw new DomainException("$name is part of the FreeSense system. It changes through System Update.");
			}
			$source = $this->source($repository === '' ? $origin[$name] : $repository, $sources);
			$verb = $operation === 'reinstall' ? ['install', '-f'] : ['upgrade'];
			$arguments = [...$verb, '-y', '-r', $source, $name];
			$dry = [...$verb, '-n', '-r', $source, $name];
			$custom = self::foreign($source);
		}
		$result = $this->catalog->plan($dry, true);
		$plan = $result['plan'];
		if ($operation === 'remove') {
			$reasons = $this->guard->removalRefusals($name, $plan, $origin, $foreign, $orphans);
			if ($result['exitCode'] !== 0 && $reasons === []) {
				$reasons[] = 'pkg could not work out what removing this would do.';
			}
		} elseif ($result['exitCode'] !== 0 && ($result['exitCode'] !== 1 || ($plan->new === [] && $plan->changed === [] && $plan->removed === []))) {
			// A dry run exits 1 when there is something to do: only one that lists nothing has failed.
			$reasons = ['pkg could not work out what this would do. Refresh the repository and try again.'];
		} elseif ($operation === 'install' && $plan->new === []) {
			$reasons = ['Nothing would be installed.'];
		} elseif (self::foreign($source)) {
			$reasons = $this->guard->installRefusals($plan, $foreign, $this->catalog->systemNames($this->system->names()), [$name]);
		} else {
			$reasons = [...($plan->removed === [] ? [] : ['It would remove installed packages.']), ...$this->guard->systemChanges($plan, $origin)];
		}
		return ['plan' => $plan->toArray(), 'reasons' => $reasons, 'ok' => $reasons === [], 'argv' => $this->catalog->argv($arguments, $custom), 'repository' => $source];
	}

	/**
	 * Review, then start the operation as the background job.
	 * @return string the job id
	 * @throws InvalidField|DomainException|RuntimeException
	 */
	public function start(string $operation, string $name, string $repository, PackageRepositories $repos): string {
		$review = $this->review($operation, $name, $repository, $repos);
		if (!$review['ok']) {
			throw new DomainException(implode(' ', $review['reasons']));
		}
		return $this->job->start($review['argv'], ['operation' => $operation, 'package' => $name, 'repository' => $review['repository']]);
	}

	/**
	 * Fetch the catalogue of one repository, or of all of them.
	 * @throws InvalidField|DomainException|RuntimeException
	 */
	public function refresh(string $repository, PackageRepositories $repos): string {
		$sources = $this->sources($repos);
		if ($repository === '') {
			return $this->job->start($this->catalog->argv(['update', '-f'], true), ['operation' => 'refresh', 'package' => '', 'repository' => '']);
		}
		$source = $this->source($repository, $sources);
		return $this->job->start($this->catalog->argv(['update', '-f', '-r', $source], self::foreign($source)), ['operation' => 'refresh', 'package' => '', 'repository' => $source]);
	}

	/**
	 * The long description of an installed package ($repository empty) or of one a configured repository offers.
	 * @throws InvalidField|RuntimeException
	 */
	public function describe(string $name, string $repository, PackageRepositories $repos): string {
		if (!PackageGuard::nameValid($name)) {
			throw new InvalidField('name', 'Invalid package name.');
		}
		return $this->catalog->info($name, $repository === '' ? null : $this->source($repository, $this->sources($repos)));
	}

	/** @param list<string> $sources */
	private function source(string $repository, array $sources): string {
		if (!in_array($repository, $sources, true)) {
			throw new InvalidField('repository', 'Choose a configured, enabled repository.');
		}
		return $repository;
	}
}
