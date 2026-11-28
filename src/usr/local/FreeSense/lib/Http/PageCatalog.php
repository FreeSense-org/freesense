<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Auth\ApiIdentity;
use InvalidArgumentException;

/* The single registration point of core management pages: lookup by request path, and the pages an identity may open. */
final readonly class PageCatalog {
	public const string API_PREFIX = '/api/v1';

	/** @var array<string,PageMatch> exact request paths */
	private array $exact;
	/** @var list<array{string,PageMatch}> pattern, match: sub-paths that carry an identifier */
	private array $patterns;

	/** @param list<PageDefinition> $pages */
	public function __construct(public array $pages) {
		$exact = [];
		$patterns = [];
		$ids = [];
		$claim = static function (string $path, PageMatch $match) use (&$exact): void {
			if (isset($exact[$path])) {
				throw new InvalidArgumentException("The page path $path is declared twice.");
			}
			$exact[$path] = $match;
		};
		foreach ($pages as $page) {
			if (!$page instanceof PageDefinition) {
				throw new InvalidArgumentException('The catalogue holds page definitions only.');
			}
			if (!preg_match('/\A[a-z][a-z0-9-]{0,63}\z/', $page->id) || isset($ids[$page->id])) {
				throw new InvalidArgumentException("The page id {$page->id} is invalid or declared twice.");
			}
			$ids[$page->id] = true;
			if (!preg_match('~\A(?:/[a-z0-9]+(?:-[a-z0-9]+)*)+\z~', $page->path)
				|| !preg_match('~\A/assets/(?!packages/|vendor/)[a-z0-9-]+(?:/[a-z0-9-]+)*\.js\z~', $page->module)) {
				throw new InvalidArgumentException("The page {$page->id} declares an invalid path or module.");
			}
			foreach ($page->queryFields as $field => $spec) {
				if (!is_string($field) || !preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $field) || !is_string($spec) || !PageDefinition::validSpec($spec)) {
					throw new InvalidArgumentException("The page {$page->id} declares an invalid query field.");
				}
			}
			$claim($page->path, new PageMatch($page, PageTarget::Shell));
			$claim(self::API_PREFIX . $page->path, new PageMatch($page, PageTarget::Data));
			$claim($page->module, new PageMatch($page, PageTarget::Asset));
			foreach ($page->subPaths as $sub) {
				if (!preg_match('~\A(?:/[a-z0-9]+(?:-[a-z0-9]+)*)+(?:/\{id\})?\z~', $sub)) {
					throw new InvalidArgumentException("The page {$page->id} declares an invalid sub-path.");
				}
				if (str_ends_with($sub, '/{id}')) {
					$prefix = substr($sub, 0, -4);
					foreach ([[$page->path . $prefix, PageTarget::Shell], [self::API_PREFIX . $page->path . $prefix, PageTarget::Editor]] as [$base, $target]) {
						$patterns[] = ['~\A' . preg_quote($base, '~') . '(?:' . $page->idPattern . ')\z~', new PageMatch($page, $target)];
					}
				} else {
					$claim($page->path . $sub, new PageMatch($page, PageTarget::Shell));
					$claim(self::API_PREFIX . $page->path . $sub, new PageMatch($page, PageTarget::Editor));
				}
			}
		}
		$this->exact = $exact;
		$this->patterns = $patterns;
	}

	/** The pages shipped with the System. Built once per process. */
	public static function standard(): self {
		static $catalog = null;
		return $catalog ??= new self(CorePages::definitions());
	}

	public function match(string $path): ?PageMatch {
		if (isset($this->exact[$path])) {
			return $this->exact[$path];
		}
		foreach ($this->patterns as [$pattern, $match]) {
			if (preg_match($pattern, $path)) {
				return $match;
			}
		}
		return null;
	}

	public function route(string $path): ?ManagementRoute {
		return $this->match($path)?->route();
	}

	/** @return list<string> the browser modules that may be served for catalogue pages */
	public function modules(): array {
		return array_map(static fn(PageDefinition $page): string => $page->module, $this->pages);
	}

	/**
	 * The pages the identity may read, plus editor-only pages (1.2 `*_edit.php` grants) whose editor surface it may open.
	 * `allowed.read` false marks an editor-only page: menus and tabs skip it, the shell routes only its editor sub-paths.
	 */
	public function navigationFor(ApiIdentity $identity): array {
		$result = [];
		foreach ($this->pages as $page) {
			$read = $identity->allows($page->readGrant);
			$edit = $page->editorGrant !== null && $identity->allows($page->editorGrant);
			if (!$read && !($edit && $page->subPaths !== [])) {
				continue;
			}
			$result[] = ['id' => $page->id, 'path' => $page->path, 'title' => $page->title, 'module' => $page->module, 'subPaths' => $page->subPaths,
				'menuSection' => $page->menuSection, 'tabGroup' => $page->tabGroup,
				'menuParent' => $page->menuParent, 'allowed' => ['read' => $read, 'edit' => $edit]];
		}
		return $result;
	}
}
