<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Auth\ApiPermission;
use InvalidArgumentException;

/**
 * One management page, declared once. The catalogue derives its clean path, its read operation under /api/v1,
 * its editor sub-paths, its browser module, its menu entry and its privileges from this record.
 * Sub-paths are the editor surfaces of the page: they use the editor grant (the read grant when none is declared).
 */
final readonly class PageDefinition {
	public const string DEFAULT_ID_PATTERN = '[a-f0-9]{32}';

	/**
	 * @param string $path clean page path such as /firewall/virtual-ips
	 * @param string $module browser module under the public document root, such as /assets/firewall/virtual-ips.js
	 * @param class-string<SystemCommand>|null $forms enum of the commands this page submits
	 * @param class-string<PageReader>|null $reader serves the read operation at /api/v1 plus the path and sub-paths
	 * @param list<string> $subPaths relative sub-paths, `{id}` stands for the identifier pattern, for example /edit and /edit/{id}
	 * @param array<string,string> $queryFields allowed query parameters, name => specification (int, int:MIN:MAX, text:MAXBYTES, hex32, enum:a|b)
	 * @param string|null $tabGroup the tab group of NavigationDefinition whose strip the shell draws above the page
	 */
	public function __construct(public string $id, public string $path, public string $title, public string $menuSection,
		public ?string $menuParent, public ApiPermission $readGrant, public ?ApiPermission $editorGrant, public string $module,
		public ?string $forms = null, public ?string $reader = null, public array $subPaths = [],
		public string $idPattern = self::DEFAULT_ID_PATTERN, public array $queryFields = [], public ?string $tabGroup = null) {}

	/** Whether a query field specification is well formed: int, int:MIN:MAX, text:MAXBYTES, hex32 or enum:a|b. */
	public static function validSpec(string $spec): bool {
		return $spec === 'int' || $spec === 'hex32'
			|| (bool)preg_match('/\Aint:(0|[1-9][0-9]{0,14}):(0|[1-9][0-9]{0,14})\z/', $spec, $range) && (int)$range[1] <= (int)$range[2]
			|| (bool)preg_match('/\Atext:([1-9][0-9]{0,2})\z/', $spec, $size) && (int)$size[1] <= 512
			|| (bool)preg_match('/\Aenum:[a-z0-9_-]{1,32}(?:\|[a-z0-9_-]{1,32}){0,31}\z/', $spec);
	}

	/**
	 * Decode and validate the query string of this page. Only the declared fields are accepted, each at most once.
	 * @return array<string,string>
	 * @throws InvalidArgumentException on an unknown, repeated, malformed or out-of-range field
	 */
	public function query(string $raw): array {
		$values = ManagementRoute::decodeQuery($raw, array_keys($this->queryFields));
		foreach ($values as $field => $value) {
			if (!self::accepts($this->queryFields[$field], $value)) {
				throw new InvalidArgumentException("Invalid value for the query field $field.");
			}
		}
		return $values;
	}

	private static function accepts(string $spec, string $value): bool {
		[$kind, $arguments] = array_pad(explode(':', $spec, 2), 2, '');
		return match ($kind) {
			'int' => (bool)preg_match('/\A(0|[1-9][0-9]{0,14})\z/', $value)
				&& ($arguments === '' || ((int)$value >= (int)explode(':', $arguments)[0] && (int)$value <= (int)explode(':', $arguments)[1])),
			'text' => strlen($value) <= (int)$arguments && preg_match('/\A\P{C}*\z/u', $value) === 1,
			'hex32' => (bool)preg_match('/\A[a-f0-9]{32}\z/', $value),
			'enum' => in_array($value, explode('|', $arguments), true),
			default => false,
		};
	}
}
