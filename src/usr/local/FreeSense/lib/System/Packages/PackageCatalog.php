<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Misc\ProxySettings;
use RuntimeException;

/**
 * Read side of the Package Manager: the installed packages, the catalogues of the configured repositories and pkg's own plans.
 * Every query runs `pkg-static` with a fixed argument vector, from the catalogues already on disk (`-U`): fetching a catalogue is
 * a job of its own. Names and repositories reach pkg only after the caller validated them.
 */
final readonly class PackageCatalog {
	public const string PKG = '/usr/local/sbin/pkg-static';
	public const int MAX_BYTES = 12582912;
	public const array ENVIRONMENT = ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'LC_ALL' => 'C'];

	/** The environment of one pkg process: the fixed one plus the saved proxy of Advanced > Miscellaneous (libfetch reads HTTP_PROXY). @return array<string,string> */
	public static function environment(?ProxySettings $proxy = null): array {
		return self::ENVIRONMENT + (($proxy ?? ProxySettings::standard())?->environment() ?? []);
	}

	/** @param Closure(list<string>,int,?array<string,string>):CommandOutput $command */
	public function __construct(private Closure $command, private PackageRepositoryFiles $files, private string $pkg = self::PKG) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...), new PackageRepositoryFiles());
	}

	/** The argument vector of one pkg call; the repository directories decide which repositories pkg can see. @param list<string> $arguments @return list<string> */
	public function argv(array $arguments, bool $custom): array {
		return [$this->pkg, '-o', 'REPOS_DIR=' . $this->files->reposDirectories($custom), ...$arguments];
	}

	/** @param list<string> $arguments */
	private function run(array $arguments, bool $custom, int $limit = self::MAX_BYTES): CommandOutput {
		return ($this->command)($this->argv($arguments, $custom), $limit, self::ENVIRONMENT);
	}

	/**
	 * @return list<array{name:string,version:string,repository:string,comment:string,status:string,available:?string}>
	 * @throws RuntimeException when pkg cannot be started or answered with an error
	 */
	public function installed(): array {
		$query = $this->run(['query', '%n|%v|%R|%c'], true);
		if ($query->exitCode !== 0) {
			throw new RuntimeException('The installed packages could not be read.');
		}
		$status = $this->statuses();
		$rows = [];
		foreach (preg_split('/\r?\n/', trim($query->stdout)) ?: [] as $line) {
			$parts = explode('|', $line, 4);
			if (count($parts) !== 4 || !PackageGuard::nameValid($parts[0])) {
				continue;
			}
			[$state, $remote] = $status[$parts[0]] ?? ['unknown', null];
			$rows[] = ['name' => $parts[0], 'version' => $parts[1], 'repository' => $parts[2], 'comment' => $parts[3], 'status' => $state, 'available' => $remote];
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']));
		return $rows;
	}

	/**
	 * pkg's own comparison of every installed package with the catalogues: `=` current, `<` update available, `>` newer than the
	 * catalogue, `?` or `!` not in any catalogue.
	 * @return array<string,array{string,?string}> name => [status, remote version]
	 */
	private function statuses(): array {
		$result = [];
		try {
			$output = $this->run(['version', '-v', '-R', '-U'], true);
		} catch (RuntimeException) {
			return [];
		}
		if ($output->exitCode !== 0) {
			return [];
		}
		foreach (preg_split('/\r?\n/', $output->stdout) ?: [] as $line) {
			if (preg_match('/\A(\S+)-([^-\s]+)\s+([=<>?!])(?:\s+(.*))?\z/', $line, $found) !== 1) {
				continue;
			}
			$remote = preg_match('/remote has (\S+?)\)?\z/', $found[4] ?? '', $version) === 1 ? $version[1] : null;
			$result[$found[1]] = [match ($found[3]) { '=' => 'current', '<' => 'update', '>' => 'newer', default => 'not_in_repository' }, $remote];
		}
		return $result;
	}

	/** @return array<string,string> installed package name => repository it came from */
	public function origins(): array {
		$origin = [];
		foreach ($this->installed() as $row) {
			$origin[$row['name']] = $row['repository'];
		}
		return $origin;
	}

	/**
	 * The dependencies that removing a package would leave behind: installed only as a dependency, from the same repository as
	 * the package, and required by nothing that stays. Empty when pkg cannot say.
	 * @return list<string>
	 */
	public function orphans(string $name): array {
		$facts = $this->run(['query', '-a', '%n|%a|%R'], true);
		$edges = $this->run(['query', '-a', '%n|%dn'], true);
		if ($facts->exitCode !== 0 || $edges->exitCode !== 0) {
			return [];
		}
		$automatic = $repository = $needs = $neededBy = [];
		foreach (preg_split('/?
/', trim($facts->stdout)) ?: [] as $line) {
			$parts = explode('|', $line);
			if (count($parts) === 3) {
				[$automatic[$parts[0]], $repository[$parts[0]]] = [$parts[1] === '1', $parts[2]];
			}
		}
		foreach (preg_split('/?
/', trim($edges->stdout)) ?: [] as $line) {
			$parts = explode('|', $line);
			if (count($parts) === 2 && PackageGuard::nameValid($parts[1])) {
				$needs[$parts[0]][] = $parts[1];
				$neededBy[$parts[1]][] = $parts[0];
			}
		}
		if (($repository[$name] ?? '') === '') {
			return [];
		}
		$gone = [$name => true];
		do {
			$more = false;
			foreach (array_keys($gone) as $package) {
				foreach ($needs[$package] ?? [] as $dependency) {
					if (!isset($gone[$dependency]) && ($automatic[$dependency] ?? false) && $repository[$dependency] === $repository[$name]
						&& array_all($neededBy[$dependency] ?? [], static fn(string $requirer): bool => isset($gone[$requirer]))) {
						$gone[$dependency] = $more = true;
					}
				}
			}
		} while ($more);
		unset($gone[$name]);
		return array_keys($gone);
	}

	/**
	 * Every package the named repositories offer, with its state against the installed packages.
	 * @param list<string> $repositories enabled repositories to read, already validated
	 * @param array<string,array{version:string,status:string}> $installed name => installed version and status
	 * @return list<array{name:string,version:string,repository:string,comment:string,state:string,installedVersion:?string}>
	 */
	public function available(array $repositories, array $installed): array {
		$rows = [];
		foreach ($repositories as $repository) {
			$output = $this->run(['rquery', '-U', '-r', $repository, '%n|%v|%c'], true);
			if ($output->exitCode !== 0) {
				continue;
			}
			foreach (preg_split('/\r?\n/', trim($output->stdout)) ?: [] as $line) {
				$parts = explode('|', $line, 3);
				if (count($parts) !== 3 || !PackageGuard::nameValid($parts[0])) {
					continue;
				}
				$have = $installed[$parts[0]] ?? null;
				$state = $have === null ? 'available' : ($have['status'] === 'update' || ($have['status'] !== 'current' && $have['version'] !== $parts[1]) ? 'update' : 'installed');
				$rows[] = ['name' => $parts[0], 'version' => $parts[1], 'repository' => $repository, 'comment' => $parts[2], 'state' => $state, 'installedVersion' => $have['version'] ?? null];
			}
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']) ?: strcmp($a['repository'], $b['repository']));
		return $rows;
	}

	/** The names the system repositories supply, asked of those repositories only. @param list<string> $systemRepositories @return list<string> */
	public function systemNames(array $systemRepositories): array {
		$names = [];
		foreach ($systemRepositories as $repository) {
			$output = $this->run(['rquery', '-U', '-r', $repository, '%n'], false);
			if ($output->exitCode === 0) {
				array_push($names, ...(preg_split('/\r?\n/', trim($output->stdout)) ?: []));
			}
		}
		return array_values(array_filter(array_unique($names), PackageGuard::nameValid(...)));
	}

	/** What pkg would do for this call (`install -n`, `upgrade -n`, `delete -n`). @param list<string> $arguments */
	public function plan(array $arguments, bool $custom): array {
		$output = $this->run($arguments, $custom, 1048576);
		return ['exitCode' => $output->exitCode, 'plan' => PackagePlan::parse($output->stdout), 'raw' => $output->stdout];
	}

	/** The long description of a package: installed, or as the repository offers it. */
	public function info(string $name, ?string $repository): string {
		$output = $repository === null
			? $this->run(['info', '-f', $name], true, 65536)
			: $this->run(['rquery', '-U', '-r', $repository, "Name: %n\nVersion: %v\nOrigin: %o\nCategories: %C\nComment: %c\nWWW: %w\nSize: %sh\nLicense: %L\n\n%e", $name], true, 65536);
		if ($output->exitCode !== 0 || trim($output->stdout) === '') {
			throw new RuntimeException('No information is available for this package.');
		}
		$text = substr($output->stdout, 0, 16384);
		// Control characters and invalid UTF-8 never reach the browser.
		$clean = preg_replace('/[^\x09\x0A\x20-\x7E\x{A0}-\x{10FFFF}]/u', '', $text);
		return is_string($clean) ? $clean : (string)preg_replace('/[^\x09\x0A\x20-\x7E]/', '?', $text);
	}
}
