<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

/**
 * The repositories FreeSense ships (never editable): name, address, verification and priority, read from the pkg configuration
 * the system packages and the update channel write. Only repositories named `FreeSense*` count as system repositories.
 */
final readonly class SystemRepositories {
	public const string DIRECTORY = '/usr/local/etc/pkg/repos';

	public function __construct(private string $directory = self::DIRECTORY) {}

	/** @return list<array{name:string,url:string,signed:bool,priority:int,enabled:bool}> */
	public function all(): array {
		$found = [];
		$files = glob($this->directory . '/*.conf') ?: [];
		sort($files);
		foreach ($files as $file) {
			$text = is_file($file) && !is_link($file) ? file_get_contents($file, length: 65537) : false;
			if (!is_string($text) || strlen($text) > 65536) {
				continue;
			}
			if (preg_match_all('/([A-Za-z][A-Za-z0-9_-]{0,63})\s*:\s*\{([^{}]*)\}/s', $text, $blocks, PREG_SET_ORDER) < 1) {
				continue;
			}
			foreach ($blocks as [, $name, $body]) {
				if (!str_starts_with($name, 'FreeSense') || isset($found[$name])) {
					continue;
				}
				$found[$name] = ['name' => $name, 'url' => preg_match('/\burl\s*:\s*"([^"\r\n]{1,255})"/', $body, $url) === 1 ? $url[1] : '',
					'signed' => preg_match('/\bsignature_type\s*:\s*"(?:fingerprints|pubkey)"/', $body) === 1,
					'priority' => preg_match('/\bpriority\s*:\s*(\d{1,3})/', $body, $priority) === 1 ? (int)$priority[1] : 0,
					'enabled' => preg_match('/\benabled\s*:\s*(?:no|false)\b/i', $body) !== 1];
			}
		}
		usort($found, static fn(array $a, array $b): int => [$b['priority'], $a['name']] <=> [$a['priority'], $b['name']]);
		return array_values($found);
	}

	/** @return list<string> names of the enabled system repositories */
	public function names(): array {
		return array_column(array_filter($this->all(), static fn(array $repo): bool => $repo['enabled']), 'name');
	}

	/** @return list<string> enabled repositories that can provide System updates */
	public function updateSources(): array {
		return array_values(array_diff($this->names(), PackageGuard::OPTIONAL_REPOSITORIES));
	}
}
