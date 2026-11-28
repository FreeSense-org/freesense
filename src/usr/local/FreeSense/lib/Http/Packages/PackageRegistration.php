<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\FileAttachment;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ScalarInput;
use FreeSense\Http\UploadField;
use FreeSense\Http\UploadedFile;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\JsonInput;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/* Bind a packaged manifest to its private PHP provider. Discovery never loads provider code. */
final readonly class PackageRegistration {
	private function __construct(public string $id, public string $title, private string $provider,
		private string $grant, private string $area, public array $commands, public ?string $menu, public ?string $menuTitle,
		public ?string $pagePath, public ?string $module, public ?array $widget, public bool $fileDownload, private ?string $archiveName,
		public array $queryFields, public ?string $serviceLabel, public ?string $menuGroup = null) {}

	/** @return array<string,self> */
	public static function installed(string $prefix): array {
		$directory = $prefix . '/share/FreeSense/web-packages';
		if (!is_dir($directory)) {
			return [];
		}
		$result = [];
		$claims = [];
		foreach (glob($directory . '/*.json') ?: [] as $file) {
			$id = basename($file, '.json');
			try {
				if (!preg_match('/\A[a-z][a-z0-9-]{0,47}\z/', $id) || is_link($file) || !is_file($file)) {
					continue;
				}
				$item = self::read($id, $file);
				$result[$id] = $item;
				if ($item->pagePath !== null) {
					$claims[$item->pagePath][] = $id;
				}
			} catch (\RuntimeException|\InvalidArgumentException|\TypeError) {
				error_log("Invalid FreeSense management registration for $id.");
			}
		}
		foreach ($claims as $owners) {
			if (count($owners) > 1) {
				foreach ($owners as $id) {
					unset($result[$id]);
				}
			}
		}
		return $result;
	}

	private static function read(string $id, string $file): self {
		$doc = JsonInput::decode(file_get_contents($file, length: 16385), 16384);
		if (!($doc instanceof \stdClass) || ($doc->id ?? null) !== $id || !is_string($doc->title ?? null)
				|| !preg_match('/\AFreeSense\\\\Packages\\\\[A-Z][A-Za-z0-9]*\\\\[A-Z][A-Za-z0-9]*\z/', $doc->provider ?? '')
				|| !preg_match('/\Apage-[a-z0-9-]+\z/', $doc->pageGrant ?? '') || !preg_match('/\Apackages\.[a-z][a-z0-9.-]*\z/', $doc->area ?? '')
				|| (property_exists($doc, 'menu') && !in_array($doc->menu, ['Services', 'VPN', 'Status', 'System'], true)) || !(($doc->operations ?? null) instanceof \stdClass)) {
			throw new \RuntimeException('Invalid package management metadata.');
		}
		if (property_exists($doc, 'menuTitle') && (!isset($doc->menu) || !is_string($doc->menuTitle)
			|| strlen($doc->menuTitle) > 48 || !preg_match('/\S/u', $doc->menuTitle) || preg_match('/[\p{C}\p{Zl}\p{Zp}]/u', $doc->menuTitle))) {
			throw new \RuntimeException('A service menu title must be a single visible label of at most 48 bytes.');
		}
		// The package's <group>: the menu group inside the section (network, security, monitoring ...), validated against the section's groups at render time.
		if (property_exists($doc, 'menuGroup') && (!isset($doc->menu) || !is_string($doc->menuGroup) || !preg_match('/\A[a-z][a-z-]{1,23}\z/', $doc->menuGroup))) {
			throw new \RuntimeException('A package menu group must be a lowercase group id and needs a menu section.');
		}
		$page = $doc->pagePath ?? null;
		$module = $doc->module ?? null;
		if (($page !== null && (!is_string($page) || !preg_match('~\A/(services|vpn|status|system)/[a-z][a-z0-9-]{0,47}(?:/[a-z][a-z0-9-]{0,47})?\z~', $page, $area)
			|| ManagementRoute::resolve($page) !== null || (isset($doc->menu) && strtolower($doc->menu) !== $area[1])))
			|| ($page === null && isset($doc->menu) && $doc->menu !== 'Services')
			|| ($module !== null && ($page === null || !is_string($module) || !preg_match('/\A[a-z][a-z0-9-]{0,47}\z/', $module)
				|| ($id !== $module && !str_starts_with($id, $module . '-'))))) {
			throw new \RuntimeException('Invalid package page route or browser module.');
		}
		$fileDownload = property_exists($doc, 'fileDownload') ? $doc->fileDownload : false;
		if (!is_bool($fileDownload)) {
			throw new \RuntimeException('Invalid package file reader registration.');
		}
		$archiveName = $doc->archiveName ?? null;
		if (property_exists($doc, 'archiveName') && (!is_string($archiveName) || !UploadedFile::validFilename($archiveName))) {
			throw new \RuntimeException('Invalid package archive filename.');
		}
		$commands = [];
		$paths = [];
		foreach ($doc->operations as $action => $definition) {
			if (!preg_match('/\A[a-z][A-Za-z0-9]*\z/', $action) || !$definition instanceof \stdClass
				|| !preg_match('~\A[a-z0-9-]+(?:/[a-z0-9-]+)*\z~', $definition->path ?? '') || isset($paths[$definition->path])
				|| ($fileDownload && $definition->path === 'files/download') || ($archiveName !== null && $definition->path === 'files/archive')
				|| !is_string($definition->label ?? null) || !(($definition->fields ?? null) instanceof \stdClass)
				|| !in_array($definition->encoding ?? null, ['json', 'multipart'], true)) {
				throw new \RuntimeException('Invalid package management operation.');
			}
			if (array_diff(array_keys(get_object_vars($definition)), ['path', 'label', 'encoding', 'fields', 'checks', 'maxUploadBytes', 'confirmation', 'requiresActivePolicy']) !== []) {
				throw new \RuntimeException('Unknown package operation property.');
			}
			$fields = [];
			$files = 0;
			foreach ($definition->fields as $name => $field) {
				if (!preg_match('/\A[a-z][A-Za-z0-9_]*\z/', $name) || !$field instanceof \stdClass || !is_bool($field->required ?? null)) {
					throw new \RuntimeException('Invalid package field.');
				}
				$descriptor = get_object_vars($field);
				if (($field->type ?? null) === 'file') {
					if (array_diff(array_keys($descriptor), ['type', 'label', 'required', 'format', 'multiple', 'minFiles', 'maxFiles',
						'maxBytes', 'maxTotalBytes', 'maxNameBytes', 'allowEmpty', 'uniqueNames']) !== [] || !isset($descriptor['maxBytes'])
						|| (array_key_exists('label', $descriptor) && (!is_string($descriptor['label']) || trim($descriptor['label']) === ''))) {
						throw new \RuntimeException('Invalid upload descriptor property, byte limit or label.');
					}
					new UploadField($descriptor);
					++$files;
				} else {
					$descriptor = ScalarInput::validateDescriptor($descriptor);
				}
				$fields[$name] = $descriptor;
			}
			if (($files > 0 && $definition->encoding !== 'multipart') || $files > 8 || count($fields) > 64) {
				throw new \RuntimeException('Invalid package request encoding or field count.');
			}
			$schema = ['path' => "/api/v1/packages/$id/" . $definition->path, 'method' => 'PUT', 'encoding' => $definition->encoding,
				'fields' => $fields, 'label' => $definition->label];
			if (property_exists($definition, 'requiresActivePolicy')) {
				if (!is_bool($definition->requiresActivePolicy)) {
					throw new \RuntimeException('Invalid policy precondition.');
				}
				$schema['requiresActivePolicy'] = $definition->requiresActivePolicy;
			}
			if (property_exists($definition, 'maxUploadBytes')) {
				$schema['maxUploadBytes'] = $definition->maxUploadBytes;
			}
			if (property_exists($definition, 'checks')) {
				$schema['checks'] = FormConditions::register($definition->checks, $fields);
			}
			$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
			if (is_string($definition->confirmation ?? null)) {
				$schema['confirmation'] = $definition->confirmation;
			}
			$commands["package.$id.$action"] = $schema;
			$paths[$definition->path] = true;
		}
		try {
			$widget=\FreeSense\Web\PackageWidget::parse($doc->dashboardWidget ?? null,$module);
		} catch (InvalidArgumentException) {
			// A malformed optional widget cannot withdraw an otherwise valid management page.
			$widget=null;
			error_log("Invalid FreeSense dashboard widget for $id.");
		}
		$queryFields = [];
		if (property_exists($doc, 'queryFields')) {
			if (!$doc->queryFields instanceof \stdClass || count(get_object_vars($doc->queryFields)) > 12) {
				throw new \RuntimeException('Invalid package query registration.');
			}
			foreach ($doc->queryFields as $name => $definition) {
				if (!preg_match('/\A[a-z][A-Za-z0-9_]{0,47}\z/', $name) || !$definition instanceof \stdClass
					|| !in_array($definition->type ?? null, ['string', 'enum', 'integer'], true)
					|| ($definition->required ?? null) !== false || isset($definition->sensitive)
					|| ($definition->type === 'string' && ($definition->maxBytes ?? 513) > 512)) {
					throw new \RuntimeException('Invalid package query field.');
				}
				$queryFields[$name] = ScalarInput::validateDescriptor(get_object_vars($definition));
			}
		}
		$serviceLabel = $doc->serviceLabel ?? null;
		if (property_exists($doc, 'serviceLabel') && (!is_string($serviceLabel) || strlen($serviceLabel) > 96
			|| !preg_match('/\S/u', $serviceLabel) || !\FreeSense\Validation\TextFormat::PrintableLine->accepts($serviceLabel))) {
			throw new \RuntimeException('A package service label must be printable text of at most 96 bytes.');
		}
		return new self($id, $doc->title, $doc->provider, $doc->pageGrant, $doc->area, $commands, $doc->menu ?? null, $doc->menuTitle ?? null, $page,
			$module, $widget, $fileDownload, $archiveName, $queryFields, $serviceLabel, $doc->menuGroup ?? null);
	}

	public function query(string $raw): array {
		return ScalarInput::query(ManagementRoute::decodeQuery($raw, array_keys($this->queryFields)), $this->queryFields);
	}

	public function values(array $query): array {
		$provider = $this->provider();
		if ($this->queryFields === []) {
			return $provider->values();
		}
		if (!$provider instanceof PackageQueryPage) {
			throw new \RuntimeException('The registered package query provider is unavailable.');
		}
		return $provider->queryValues($query);
	}

	/** Apply the registered form contract to saved or local scalar settings after revision checking. */
	public function draftFields(string $action, array $input): array {
		$command = $this->commands["package.{$this->id}.$action"] ?? throw new InvalidArgumentException('Unknown package operation.');
		$schema = $command['fields'];
		unset($schema['revision']);
		if (array_diff_key($input, $schema)) {
			throw new InvalidArgumentException('Unexpected package settings.');
		}
		$result = [];
		foreach ($schema as $name => $field) {
			if (!array_key_exists($name, $input)) {
				if ($field['required']) {
					throw new InvalidField($name, 'Supply this field.');
				}
				continue;
			}
			try {
				$result[$name] = ScalarInput::normalize($input[$name], $field, false);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($name, $error->getMessage());
			}
		}
		foreach (FormConditions::errors($command['checks'] ?? [], $result) as $name => $message) {
			throw new InvalidField($name, $message);
		}
		return $result;
	}

	public function navigation(): array {
		return array_filter(['id' => $this->id, 'title' => $this->title, 'path' => $this->pagePath, 'menu' => $this->menu,
			'menuTitle' => $this->menuTitle, 'menuGroup' => $this->menuGroup, 'module' => $this->module], static fn($value): bool => $value !== null);
	}

	public function downloadPath(): ?string {
		return $this->fileDownload ? "/api/v1/packages/{$this->id}/files/download" : null;
	}

	public function archivePath(): ?string {
		return $this->archiveName === null ? null : "/api/v1/packages/{$this->id}/files/archive";
	}

	public function downloads(): array {
		$descriptors = [];
		if ($this->fileDownload) $descriptors['download'] = ['path' => $this->downloadPath(), 'maxBytes' => FileAttachment::MAX_BYTES];
		if ($this->archiveName !== null) $descriptors['archive'] = ['path' => $this->archivePath(), 'filename' => $this->archiveName,
			'maxBytes' => FileAttachment::MAX_ARCHIVE_BYTES];
		return $descriptors;
	}

	public function readFile(string $raw, bool $archive = false): ManagementResponse {
		try {
			$query = ManagementRoute::decodeQuery($raw, ['filename']);
		} catch (InvalidArgumentException) {
			return ManagementResponse::error(400, 'invalid_query', 'Supply a single filename.');
		}
		if (!UploadedFile::validFilename($query['filename'] ?? '')) {
			return ManagementResponse::error(422, 'invalid_filename', 'Select a valid filename.');
		}
		if ($archive && ($this->archiveName === null || $query['filename'] !== $this->archiveName)) {
			return ManagementResponse::error(404, 'not_found', 'The selected archive is unavailable.');
		}
		$page = $this->provider();
		if ($archive) {
			if (!$page instanceof PackageArchiveReader) throw new \RuntimeException('The registered archive reader is unavailable.');
			$file = $page->archive();
			if (!$file->archive || $file->filename !== $this->archiveName) throw new \RuntimeException('Invalid package archive response.');
			return ManagementResponse::attachment($file);
		}
		if (!$this->fileDownload || !$page instanceof PackageFileReader) {
			throw new \RuntimeException('The registered package file reader is unavailable.');
		}
		$file = $page->download($query['filename']);
		if ($file !== null && ($file->archive || $file->filename !== $query['filename'])) throw new \RuntimeException('Invalid package file response.');
		return $file === null ? ManagementResponse::error(404, 'not_found', 'The selected file is unavailable.')
			: ManagementResponse::attachment($file);
	}

	public function allowed(ApiIdentity $identity, bool $write = false): bool {
		return $identity->allowsPackage($this->area, $this->grant, $write);
	}

	public function provider(): PackagePage {
		if (!is_subclass_of($this->provider, PackagePage::class)) {
			throw new \RuntimeException('The registered package provider is unavailable.');
		}
		$class = $this->provider;
		return new $class();
	}
}
