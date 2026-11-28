<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

use RuntimeException;

/**
 * The pkg files of the custom repositories, rendered from the configuration into a directory pkg does not read by itself
 * (`custom-repos`, `custom-keys`). The system upgrader and every FreeSense operation read only the system directories, so a
 * custom repository can never take part in a system update; operations that want it pass the directory list explicitly
 * (`reposDirectories(true)`).
 */
final readonly class PackageRepositoryFiles {
	public const string CONFIG_ROOT = '/usr/local/etc/pkg';
	public const array SYSTEM_DIRECTORIES = ['/etc/pkg/', '/usr/local/etc/pkg/repos/'];
	public const string CACHE_ROOT = '/var/db/pkg/repos';

	public function __construct(private string $root = self::CONFIG_ROOT, private string $cache = self::CACHE_ROOT) {}

	/** The REPOS_DIR value: the system directories, plus the custom one when wanted. */
	public function reposDirectories(bool $withCustom): string {
		$dirs = self::SYSTEM_DIRECTORIES;
		if ($withCustom) {
			$dirs[] = $this->root . '/custom-repos/';
		}
		return implode(',', $dirs);
	}

	/**
	 * Everything that has to exist on disk, as path (relative to the configuration root) => content. The FreeBSD repository is the shipped
	 * definition switched on at the lowest priority.
	 * @param list<PackageRepository> $repos
	 * @return array<string,string>
	 */
	public function render(array $repos, bool $freebsd): array {
		$files = [];
		$priorities = PackageRepository::priorities($repos);
		foreach ($repos as $repo) {
			$files["custom-repos/{$repo->name}.conf"] = $this->conf($repo, $priorities[$repo->name]);
			if ($repo->signatureType === 'fingerprints') {
				$files["custom-keys/{$repo->name}/trusted/{$repo->name}"] = "function: \"sha256\"\nfingerprint: \"{$repo->key}\"\n";
				$files["custom-keys/{$repo->name}/revoked/.keep"] = '';
			} elseif ($repo->signatureType === 'pubkey') {
				$files["custom-keys/{$repo->name}/pubkey.pem"] = PackageRepository::publicKeyPem($repo->key);
			}
		}
		if ($freebsd) {
			$files['custom-repos/' . PackageRepository::FREEBSD . '.conf'] = PackageRepository::FREEBSD . ': { enabled: yes, priority: ' . PackageRepository::PRIORITY_FREEBSD . " }\n";
		}
		return $files;
	}

	private function conf(PackageRepository $repo, int $priority): string {
		$lines = ["{$repo->name}: {", '  url: ' . self::string($repo->url) . ',', '  mirror_type: "none",'];
		if ($repo->signatureType === 'fingerprints') {
			array_push($lines, '  signature_type: "fingerprints",', '  fingerprints: ' . self::string($this->root . "/custom-keys/{$repo->name}") . ',');
		} elseif ($repo->signatureType === 'pubkey') {
			array_push($lines, '  signature_type: "pubkey",', '  pubkey: ' . self::string($this->root . "/custom-keys/{$repo->name}/pubkey.pem") . ',');
		}
		array_push($lines, "  priority: $priority,", '  enabled: ' . ($repo->enable ? 'yes' : 'no'), "}\n");
		return implode("\n", $lines);
	}

	/** A UCL string value; validated input cannot hold a quote, this keeps it that way. */
	private static function string(string $value): string {
		return '"' . str_replace(['\\', '"', "\n", "\r"], ['\\\\', '\\"', '', ''], $value) . '"';
	}

	/**
	 * Make the pkg files match the configuration: write each group into a staging directory and swap it in. Safe to repeat.
	 * @param list<PackageRepository> $repos
	 */
	public function apply(array $repos, bool $freebsd): void {
		$groups = ['custom-repos' => [], 'custom-keys' => []];
		foreach ($this->render($repos, $freebsd) as $path => $content) {
			[$group, $rest] = explode('/', $path, 2);
			$groups[$group][$rest] = $content;
		}
		foreach ($groups as $group => $members) {
			$dir = $this->root . '/' . $group;
			$stage = $dir . '.new';
			$old = $dir . '.old';
			self::remove($stage);
			self::remove($old);
			if ($members === []) {
				self::remove($dir);
				continue;
			}
			foreach ($members as $rest => $content) {
				$target = $stage . '/' . $rest;
				if (!is_dir(dirname($target)) && !mkdir(dirname($target), 0755, true) && !is_dir(dirname($target))) {
					throw new RuntimeException('Cannot create the package repository directory.');
				}
				if (file_put_contents($target, $content) !== strlen($content) || !chmod($target, 0644)) {
					throw new RuntimeException('Cannot write the package repository files.');
				}
			}
			if (is_dir($dir) && !rename($dir, $old)) {
				throw new RuntimeException('Cannot replace the package repository files.');
			}
			if (!rename($stage, $dir)) {
				throw new RuntimeException('Cannot replace the package repository files.');
			}
			self::remove($old);
		}
	}

	/** Forget the cached catalogue of a repository, so its packages are no longer offered. */
	public function forgetCatalogue(string $name): void {
		if (PackageRepository::nameValid($name)) {
			self::remove($this->cache . '/' . $name);
		}
	}

	private static function remove(string $path): void {
		if (is_link($path) || is_file($path)) {
			unlink($path);
			return;
		}
		if (!is_dir($path)) {
			return;
		}
		foreach (scandir($path) ?: [] as $entry) {
			if ($entry !== '.' && $entry !== '..') {
				self::remove($path . '/' . $entry);
			}
		}
		rmdir($path);
	}
}
