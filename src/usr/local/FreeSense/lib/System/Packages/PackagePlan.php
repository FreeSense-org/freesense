<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

/**
 * What pkg says it will do (`pkg install -n`, `upgrade -n`, `delete -n`): the packages to install (name, version, repository),
 * to change (name, detail, repository) and to remove.
 */
final readonly class PackagePlan {
	/**
	 * @param list<array{name:string,version:string,repository:string}> $new
	 * @param list<array{name:string,detail:string,repository:string}> $changed
	 * @param list<string> $removed
	 */
	public function __construct(public array $new = [], public array $changed = [], public array $removed = []) {}

	public static function parse(string $output): self {
		$new = $changed = $removed = [];
		$section = '';
		foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
			if (preg_match('/\ANew packages to be INSTALLED:/', $line) === 1) {
				$section = 'new';
			} elseif (preg_match('/\AInstalled packages to be (?:UPGRADED|REINSTALLED|DOWNGRADED):/', $line) === 1) {
				$section = 'changed';
			} elseif (preg_match('/\A(?:Installed|Existing) packages to be REMOVED:/', $line) === 1) {
				$section = 'removed';
			} elseif (preg_match('/\A[A-Z][A-Za-z ]+:\z/', $line) === 1 || trim($line) === '') {
				$section = '';
			} elseif ($section !== '' && preg_match('/\A\s+(\S+?): (.+?)(?: \[([^\]]+)\])?(?: \(required by [^()]*\))?\z/', $line, $found) === 1) {
				if ($section === 'removed') {
					$removed[] = $found[1];
				} elseif ($section === 'new') {
					$new[] = ['name' => $found[1], 'version' => $found[2], 'repository' => $found[3] ?? ''];
				} else {
					$changed[] = ['name' => $found[1], 'detail' => $found[2], 'repository' => $found[3] ?? ''];
				}
			} elseif ($section === 'removed' && preg_match('/\A\s+(\S+)\z/', $line, $found) === 1) {
				$removed[] = $found[1];
			}
		}
		return new self($new, $changed, $removed);
	}

	/** @return array{new:list<array<string,string>>,changed:list<array<string,string>>,removed:list<string>} */
	public function toArray(): array {
		return ['new' => $this->new, 'changed' => $this->changed, 'removed' => $this->removed];
	}
}
