<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Packages\PackageManager;
use FreeSense\System\Packages\PackageRepositories;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** System > Package Manager > Install: start the one background package operation (install, reinstall, upgrade, remove). */
enum PackageInstallForm: string implements SystemCommand {
	case Start = 'startPackageOperation';

	public const string PAGE = '/system/packages/install';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . '/start';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditPackageInstall;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => [
			'operation' => ['type' => 'enum', 'required' => true, 'choices' => PackageManager::OPERATIONS, 'label' => 'Operation'],
			'name' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 128, 'label' => 'Package'],
			'repository' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 64, 'label' => 'Repository'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?PackageManager $manager = null): array {
		$manager ??= PackageManager::standard();
		try {
			// The grant is checked and the repositories are read under the lock; pkg then runs without holding it.
			$document = $store->withLockedDocument(static function (DOMDocument $document) use ($authorize): DOMDocument {
				$authorize($document);
				return $document;
			});
			$job = $manager->start($values['operation'], $values['name'], $values['repository'], new PackageRepositories($document));
			return ['message' => 'The package operation started.', 'job' => $job];
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'package_refused', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'package_failed', $error->getMessage());
		}
	}
}
