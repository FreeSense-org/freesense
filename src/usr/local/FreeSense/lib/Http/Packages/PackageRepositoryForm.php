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
use FreeSense\System\Packages\PackageRepository;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * System > Package Manager > Repositories writes. Each runs under the configuration lock after the caller's grant is rechecked and
 * a stale revision is refused; a committed change renders the pkg files before the lock is released.
 */
enum PackageRepositoryForm: string implements SystemCommand {
	case Save = 'savePackageRepository';
	case Delete = 'deletePackageRepository';
	case Toggle = 'togglePackageRepository';
	case Move = 'movePackageRepository';
	case Freebsd = 'setFreebsdRepository';
	case Refresh = 'refreshPackageRepository';

	public const string PAGE = '/system/packages/repositories';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Save => '/save', self::Delete => '/delete', self::Toggle => '/toggle', self::Move => '/move', self::Freebsd => '/freebsd', self::Refresh => '/refresh',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditPackageRepositories;
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['type' => 'revision', 'required' => true];
		$id = ['type' => 'string', 'required' => true, 'minBytes' => 12, 'maxBytes' => 12, 'label' => 'Repository'];
		$fields = match ($this) {
			self::Save => ['revision' => $revision, 'id' => ['type' => 'string', 'required' => false, 'minBytes' => 0, 'maxBytes' => 12, 'label' => 'Repository'],
				'enable' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable'],
				'name' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'label' => 'Name'],
				'descr' => ['type' => 'string', 'required' => false, 'maxBytes' => 120, 'format' => 'printableLine', 'label' => 'Description'],
				'url' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 255, 'label' => 'Address'],
				'signature_type' => ['type' => 'enum', 'required' => true, 'choices' => PackageRepository::SIGNATURES, 'label' => 'Signed with'],
				'key' => ['type' => 'string', 'required' => false, 'maxBytes' => 4096, 'label' => 'Key'],
				'ack_unsigned' => ['type' => 'boolean', 'required' => false, 'label' => 'Unsigned']],
			self::Delete, self::Toggle => ['revision' => $revision, 'id' => $id],
			self::Move => ['revision' => $revision, 'id' => $id, 'direction' => ['type' => 'enum', 'required' => true, 'choices' => ['up', 'down'], 'label' => 'Direction']],
			self::Freebsd => ['revision' => $revision, 'enable' => ['type' => 'boolean', 'required' => true, 'label' => 'FreeBSD packages']],
			self::Refresh => ['repository' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 64, 'label' => 'Repository']],
		};
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => $fields];
		if ($this === self::Delete) {
			$schema['confirmation'] = 'Delete this repository? Packages already installed from it stay installed.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?PackageManager $manager = null): array {
		$manager ??= PackageManager::standard();
		try {
			if ($this === self::Refresh) {
				$document = $store->withLockedDocument(static function (DOMDocument $document) use ($authorize): DOMDocument {
					$authorize($document);
					return $document;
				});
				return ['message' => 'The package list is being fetched.', 'job' => $manager->refresh($values['repository'], new PackageRepositories($document))];
			}
			return $store->editDocument(function (DOMDocument $document) use ($authorize, $values): array {
				$authorize($document);
				$repos = new PackageRepositories($document);
				if (!hash_equals($repos->revision(), $values['revision'])) {
					throw new FormError(409, 'revision_conflict', 'The repositories changed. Refresh before saving.');
				}
				$forget = null;
				$message = match ($this) {
					self::Save => $repos->save($values, $values['id'] ?? '')->name . ' saved.',
					self::Delete => ($forget = $repos->delete($values['id'])->name) . ' deleted.',
					self::Toggle => $repos->toggle($values['id'])->name . ' changed.',
					self::Move => $this->moved($repos, $values),
					self::Freebsd => $this->freebsd($repos, $values['enable']),
				};
				return ['message' => $message, 'revision' => $repos->revision(), 'forget' => $forget];
			}, function (DOMDocument $document, array $result) use ($manager): array {
				$repos = new PackageRepositories($document);
				$manager->files()->apply($repos->all(), $repos->freebsdEnabled());
				if ($result['forget'] !== null) {
					$manager->files()->forgetCatalogue($result['forget']);
				}
				unset($result['forget']);
				return $result;
			});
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

	private function moved(PackageRepositories $repos, array $values): string {
		$repos->move($values['id'], $values['direction']);
		return 'The repository order changed.';
	}

	private function freebsd(PackageRepositories $repos, bool $enable): string {
		$repos->setFreebsd($enable);
		return $enable ? 'The FreeBSD package repository is enabled.' : 'The FreeBSD package repository is disabled.';
	}
}
