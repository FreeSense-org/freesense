<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use DOMDocument;
use FreeSense\Fleet\NodeBackup;
use FreeSense\Fleet\NodeFiles;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\Backup\BackupArea;
use FreeSense\Config\Backup\BackupBuilder;
use FreeSense\Config\Backup\BackupFile;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\SettingsBundle;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;
use OutOfBoundsException;
use RuntimeException;

/**
 * Diagnostics > Backup & Restore (pinned diag_backup.php) and the download and restore actions of the configuration
 * history (pinned diag_confbak.php). Every command takes a full administrator.
 */
enum BackupForm: string implements SystemCommand {
	case FleetConsent = 'saveFleetBackupConsent';
	case Download = 'downloadConfigurationBackup';
	case Restore = 'restoreConfigurationBackup';
	case DownloadRevision = 'downloadConfigurationRevision';
	case RestoreRevision = 'restoreConfigurationRevision';

	public const string PAGE = '/diagnostics/backup';
	public const string PATH = '/api/v1' . self::PAGE;
	private const string DENIED = 'A backup holds every password and key. Only an administrator with all pages may use it.';

	public function path(): string {
		return self::PATH . match ($this) {
			self::FleetConsent => '/fleet-consent', self::Download => '/download', self::Restore => '/restore', self::DownloadRevision => '/revision', self::RestoreRevision => '/revert',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::RunBackup;
	}

	public function schema(?DOMDocument $document = null): array {
		$areas = ['', ...array_map(static fn(BackupArea $area): string => $area->value, BackupArea::cases())];
		$secret = static fn(string $label): array => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 256, 'label' => $label,
			'sensitive' => true];
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$id = ['type' => 'string', 'format' => 'configurationRevision', 'required' => true, 'maxBytes' => 20];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => match ($this) {
			self::FleetConsent => ['revision'=>['type'=>'revision','required'=>true], 'enabled'=>$flag('Allow this Fleet controller to retrieve the full configuration, including credentials')],
			self::Download => [
				'backuparea' => ['type' => 'enum', 'choices' => $areas, 'required' => true, 'label' => 'Backup area'],
				'nopackages' => $flag('Skip packages'), 'backupdata' => $flag('Include extra data'), 'backupssh' => $flag('Backup SSH keys'),
				'encrypt' => $flag('Encrypt this configuration file.'), 'encrypt_password' => $secret('Password'),
				'encrypt_password_confirm' => $secret('Confirm'),
			],
			self::Restore => [
				'restorearea' => ['type' => 'enum', 'choices' => $areas, 'required' => true, 'label' => 'Restore area'],
				'conffile' => ['type' => 'file', 'required' => true, 'label' => 'Configuration file', 'maxNameBytes' => 255, 'maxFiles' => 1,
					'maxBytes' => BackupFile::MAX_BYTES, 'maxTotalBytes' => BackupFile::MAX_BYTES, 'allowEmpty' => false],
				'decrypt' => $flag('Configuration file is encrypted.'), 'decrypt_password' => $secret('Password'),
				'reboot' => $flag('Reboot after restoring'),
			],
			self::DownloadRevision => ['id' => $id],
			self::RestoreRevision => ['id' => $id, 'reboot' => $flag('Reboot after restoring')],
		}];
		if ($this === self::FleetConsent) $schema['confirmation'] = 'Apply this Fleet backup permission to the enrolled controller?';
		if ($this === self::Restore) {
			$schema['encoding'] = 'multipart';
		}
		if ($this === self::Restore || $this === self::RestoreRevision) {
			$schema['confirmation'] = $this === self::Restore ? 'Restore the configuration from this file? The current settings are replaced.'
				: 'Restore the whole configuration from this revision, users and passwords included?';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?RestoreRunner $runner = null,
		?BackupBuilder $builder = null): array {
		$store->withLockedDocument(static fn(DOMDocument $document) => FullAdministrator::permit($document, $authorize, self::DENIED));
		$runner ??= new RestoreRunner($store);
		$again = static fn(DOMDocument $document) => FullAdministrator::permit($document, $authorize, self::DENIED);
		try {
			return match ($this) {
				self::FleetConsent => $store->withLockedDocument(static function (DOMDocument $doc) use ($store,$again,$values): array {
					$again($doc);
					$files = new NodeFiles($store->directory);
					$status = NodeBackup::status($files,$doc);
					if ($status === null || !hash_equals($status['revision'],$values['revision'])) throw new FormError(409,'revision_conflict','Refresh the managed enrollment before changing backup access.');
					if ($values['enabled']) NodeBackup::enable($files,$doc);
					else NodeBackup::disable($files);
					return NodeBackup::status($files,$doc);
				}),
				self::Download => $this->download($store, $values, $builder ?? new BackupBuilder()),
				self::DownloadRevision => $this->revision($store, $values['id']),
				self::Restore => $runner->run(self::upload($values), $values['restorearea'] === '' ? null : BackupArea::from($values['restorearea']),
					$values['reboot'], $again, 'an uploaded file'),
				self::RestoreRevision => $runner->run(self::select($store, $values['id']), null, $values['reboot'], $again, 'revision ' . $values['id']),
			};
		} catch (FormError $error) {
			throw $error;
		} catch (OutOfBoundsException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			$field = $this === self::Restore ? 'conffile' : ($this === self::Download ? 'backuparea' : 'id');
			throw new FormError(422, 'invalid_fields', $error->getMessage(), [$field => $error->getMessage()]);
		} catch (RuntimeException $error) {
			throw new FormError(503, 'backup_failed', $error->getMessage());
		}
	}

	/** @return array{name:string,data:string} the file as base64, for the browser to save */
	private function download(ConfigurationStore $store, array $values, BackupBuilder $builder): array {
		$passphrase = null;
		if ($values['encrypt']) {
			if (strlen($values['encrypt_password']) < SettingsBundle::MINIMUM_PASSPHRASE) {
				throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.',
					['encrypt_password' => 'The password needs at least 8 characters.']);
			}
			if ($values['encrypt_password'] !== $values['encrypt_password_confirm']) {
				throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.',
					['encrypt_password_confirm' => 'Supplied password and confirmation do not match.']);
			}
			$passphrase = $values['encrypt_password'];
		}
		$file = $builder->build($store->read(), $values['backuparea'] === '' ? null : BackupArea::from($values['backuparea']),
			['nopackages' => $values['nopackages'], 'extra' => $values['backupdata'], 'ssh' => $values['backupssh'], 'passphrase' => $passphrase], time());
		return ['name' => $file['name'], 'data' => base64_encode($file['content'])];
	}

	/** @return array{name:string,data:string} */
	private function revision(ConfigurationStore $store, string $id): array {
		$xml = self::select($store, $id);
		return ['name' => 'config-' . $id . '.xml', 'data' => base64_encode($xml)];
	}

	private static function select(ConfigurationStore $store, string $id): string {
		return $store->exchange(static fn(string $current, $history): string => $history->select($current, $id));
	}

	private static function upload(array $values): string {
		$stream = $values['conffile']->open();
		try {
			$bytes = (string)stream_get_contents($stream, BackupFile::MAX_BYTES + 1);
		} finally {
			fclose($stream);
		}
		return BackupFile::open($bytes, $values['decrypt'] ? $values['decrypt_password'] : '');
	}
}
