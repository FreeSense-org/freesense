<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use DOMDocument;
use FreeSense\Http\Backup\FullAdministrator;
use FreeSense\Http\FileAttachment;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ScalarInput;
use FreeSense\Http\UploadField;
use FreeSense\Http\UploadedFile;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\JsonInput;
use FreeSense\Language\Catalogues;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/* Bind a packaged manifest to its private PHP provider. Discovery never loads provider code. */
final readonly class PackageRegistration {
	/** Every top-level property a manifest may carry. */
	private const array PROPERTIES = ['id', 'title', 'provider', 'pageGrant', 'area', 'operations', 'menu', 'menuTitle', 'menuGroup', 'pagePath', 'module',
		'tab', 'fileDownload', 'fullAdminDownload', 'archiveName', 'queryFields', 'fullAdminQueryFields', 'serviceLabel', 'dashboardWidget', 'logs', 'pfHook', 'rawFields'];

	private function __construct(public string $id, public string $title, private string $provider,
		private string $grant, private string $area, public array $commands, public ?string $menu, public ?string $menuTitle,
		public ?string $pagePath, public ?string $module, public ?array $widget, public bool $fileDownload, private ?string $archiveName,
		public array $queryFields, public ?string $serviceLabel, public ?string $menuGroup = null, private ?array $tab = null, private bool $fullAdminDownload = false, private array $fullAdminQueryFields = [],
		/** The package's log on Status > System Logs > Packages: [label, file below /var/log] */ public ?array $logs = null,
		/** The firewall hook the package declares (PackageHookDeclaration::parse), or null */ public ?array $pfHook = null,
		/** The form fields that carry raw text for a privileged parser; they need the strong grant `<pageGrant>-advanced` (RawGate), or null */ public ?array $rawFields = null) {}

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
		// A package's own language files are checked here as well; a bad file is refused (Catalogues skips it) and named,
		// and neither the registrations nor the other languages of the package are affected.
		foreach (self::languageProblems($prefix) as $path => $reason) {
			error_log("Invalid FreeSense package language file $path: $reason");
		}
		return $result;
	}

	/**
	 * The language files shipped by installed packages (`lang/<package-id>/<code>.json`, every owner but core) that cannot
	 * be used: path => reason. A refused file costs its package that one language only.
	 * @return array<string,string>
	 */
	public static function languageProblems(string $prefix): array {
		$catalogues = new Catalogues($prefix . '/share/FreeSense/lang');
		$problems = [];
		foreach ($catalogues->owners() as $owner) {
			if ($owner !== Catalogues::CORE) {
				$problems += $catalogues->validateOwner($owner);
			}
		}
		return $problems;
	}

	private static function read(string $id, string $file): self {
		$doc = JsonInput::decode(file_get_contents($file, length: 65537), 65536);
		if (!($doc instanceof \stdClass) || ($doc->id ?? null) !== $id || !is_string($doc->title ?? null)
				|| !preg_match('/\AFreeSense\\\\Packages\\\\[A-Z][A-Za-z0-9]*\\\\[A-Z][A-Za-z0-9]*\z/', $doc->provider ?? '')
				|| !preg_match('/\Apage-[a-z0-9-]+\z/', $doc->pageGrant ?? '') || !preg_match('/\Apackages\.[a-z][a-z0-9.-]*\z/', $doc->area ?? '')
				|| (property_exists($doc, 'menu') && !in_array($doc->menu, ['Services', 'VPN', 'Status', 'System'], true)) || !(($doc->operations ?? null) instanceof \stdClass)) {
			throw new \RuntimeException('Invalid package management metadata.');
		}
		// A misspelled property is an error, not a silent default: language files are found by package id, never by a manifest entry.
		if (array_diff(array_keys(get_object_vars($doc)), self::PROPERTIES) !== []) {
			throw new \RuntimeException('Unknown package registration property.');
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
		$tab = null;
		if (property_exists($doc, 'tab')) {
			$t = $doc->tab;
			if ($page === null || !($t instanceof \stdClass) || !is_string($t->group ?? null)
				|| !preg_match('/\A[a-z][a-z0-9-]{0,31}\z/', $t->group) || !is_string($t->label ?? null)
				|| !preg_match('/\A[[:alnum:]][[:alnum:] -]{0,47}\z/', $t->label)
				|| !is_int($t->order ?? null) || $t->order < 0 || $t->order > 255) {
				throw new \RuntimeException('Invalid package navigation tab.');
			}
			$tab = ['group'=>$t->group, 'label'=>$t->label, 'order'=>$t->order];
		}
		$fileDownload = property_exists($doc, 'fileDownload') ? $doc->fileDownload : false;
		$fullAdminDownload = property_exists($doc, 'fullAdminDownload') ? $doc->fullAdminDownload : false;
		if (!is_bool($fileDownload) || !is_bool($fullAdminDownload) || ($fullAdminDownload && !$fileDownload)) {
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
			if (($files > 0 && $definition->encoding !== 'multipart') || $files > 8 || count($fields) > 128) {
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
		$fullAdminQueryFields = $doc->fullAdminQueryFields ?? [];
		if (!is_array($fullAdminQueryFields) || !array_is_list($fullAdminQueryFields)
			|| array_any($fullAdminQueryFields,static fn(mixed $key): bool => !is_string($key) || !isset($queryFields[$key]))) {
			throw new \RuntimeException('Invalid privileged query field registration.');
		}
		$logs = null;
		if (property_exists($doc, 'logs')) {
			$l = $doc->logs;
			// The log is a plain file below /var/log; the logs of the System and the firewall are read by their own pages.
			if (!($l instanceof \stdClass) || array_diff(array_keys(get_object_vars($l)), ['label', 'file']) !== []
				|| !is_string($l->label ?? null) || !preg_match('/\A[[:alnum:]][[:alnum:] .-]{0,47}\z/', $l->label)
				|| !is_string($l->file ?? null) || !preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/', $l->file)
				|| in_array($l->file, [...array_map(static fn(\FreeSense\System\Logs\LogDefinition $log): string => basename($log->file), (new \FreeSense\System\Logs\LogCatalog())->all()),
					basename((new \FreeSense\System\Logs\LogCatalog())->firewall->file)], true)) {
				throw new \RuntimeException('Invalid package log registration.');
			}
			$logs = ['label' => $l->label, 'file' => $l->file];
		}
		// A package that asks the packet filter for tables or redirects declares them here; a bad declaration refuses the registration.
		$pfHook = property_exists($doc, 'pfHook') ? \FreeSense\Firewall\Packages\PackageHookDeclaration::parse($id, $doc->pfHook) : null;
		// Raw fields: the registration names them, the grant is derived from the page grant and must be a listed strong grant.
		$rawFields = null;
		if (property_exists($doc, 'rawFields')) {
			$rawFields = $doc->rawFields;
			if (!is_array($rawFields) || !array_is_list($rawFields) || $rawFields === [] || count($rawFields) > 64
				|| array_any($rawFields, static fn(mixed $name): bool => !is_string($name) || !preg_match('/\A[A-Za-z][A-Za-z0-9_. -]{0,63}\z/', $name))
				|| count(array_unique($rawFields)) !== count($rawFields)
				|| !isset(\FreeSense\Auth\Accounts\PrivilegeCatalog::STRONG[RawGate::grantFor($doc->pageGrant)])) {
				throw new \RuntimeException('Invalid raw field registration: it needs a list of field names and a listed <page grant>-advanced strong grant.');
			}
		}
		$serviceLabel = $doc->serviceLabel ?? null;
		if (property_exists($doc, 'serviceLabel') && (!is_string($serviceLabel) || strlen($serviceLabel) > 96
			|| !preg_match('/\S/u', $serviceLabel) || !\FreeSense\Validation\TextFormat::PrintableLine->accepts($serviceLabel))) {
			throw new \RuntimeException('A package service label must be printable text of at most 96 bytes.');
		}
		return new self($id, $doc->title, $doc->provider, $doc->pageGrant, $doc->area, $commands, $doc->menu ?? null, $doc->menuTitle ?? null, $page,
			$module, $widget, $fileDownload, $archiveName, $queryFields, $serviceLabel, $doc->menuGroup ?? null, $tab, $fullAdminDownload, $fullAdminQueryFields, $logs, $pfHook, $rawFields);
	}

	public function query(string $raw): array {
		return ScalarInput::query(ManagementRoute::decodeQuery($raw, array_keys($this->queryFields)), $this->queryFields);
	}

	public function values(array $query, ?DOMDocument $document = null, ?ApiIdentity $identity = null): array {
		if (array_intersect($this->fullAdminQueryFields, array_keys($query)) !== []
			&& ($document === null || $identity === null || !FullAdministrator::allows($document,$identity))) {
			throw new FormError(403, 'forbidden', 'Only an administrator with all pages may compare full configurations.');
		}
		$provider = $this->provider();
		if ($provider instanceof IdentityAwarePackagePage && $identity !== null) {
			$provider = $provider->forIdentity($identity);
		}
		if ($this->queryFields === []) {
			return $this->withRawGate($provider->values(), $identity);
		}
		if (!$provider instanceof PackageQueryPage) {
			throw new \RuntimeException('The registered package query provider is unavailable.');
		}
		return $this->withRawGate($provider->queryValues($query), $identity);
	}

	/** The grant of the registered raw fields (RawGate::grantFor), or null when the package has none. */
	public function rawGrant(): ?string {
		return $this->rawFields === null ? null : RawGate::grantFor($this->grant);
	}

	/** The registration states which fields are gated and whether the caller may change them; the page adds what waits for confirmation. */
	private function withRawGate(array $values, ?ApiIdentity $identity): array {
		if ($this->rawFields !== null) {
			$grant = RawGate::grantFor($this->grant);
			$values['advanced'] = array_replace(is_array($values['advanced'] ?? null) ? $values['advanced'] : [],
				['grant' => $grant, 'held' => $identity?->holdsStrong($grant) === true, 'fields' => $this->rawFields]);
		}
		return $values;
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
			'menuTitle' => $this->menuTitle, 'menuGroup' => $this->menuGroup, 'module' => $this->module, 'tab' => $this->tab], static fn($value): bool => $value !== null);
	}

	public function downloadPath(): ?string {
		return $this->fileDownload ? "/api/v1/packages/{$this->id}/files/download" : null;
	}

	public function archivePath(): ?string {
		return $this->archiveName === null ? null : "/api/v1/packages/{$this->id}/files/archive";
	}

	public function downloads(DOMDocument $document, ApiIdentity $identity): array {
		if ($this->fullAdminDownload && !FullAdministrator::allows($document, $identity)) return [];
		$descriptors = [];
		if ($this->fileDownload) $descriptors['download'] = ['path' => $this->downloadPath(), 'maxBytes' => FileAttachment::MAX_BYTES];
		if ($this->archiveName !== null) $descriptors['archive'] = ['path' => $this->archivePath(), 'filename' => $this->archiveName,
			'maxBytes' => FileAttachment::MAX_ARCHIVE_BYTES];
		return $descriptors;
	}

	public function readFile(DOMDocument $document, ApiIdentity $identity, string $raw, bool $archive = false): ManagementResponse {
		if ($this->fullAdminDownload && !FullAdministrator::allows($document, $identity)) {
			return ManagementResponse::error(403, 'forbidden', 'Only an administrator with all pages may download a full configuration.');
		}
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
