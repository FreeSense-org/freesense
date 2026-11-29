<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use Closure;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\Backup\BackupArea;
use FreeSense\Config\Backup\BackupBuilder;
use FreeSense\Config\Backup\BackupFile;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\RemoteBackup\RemoteBackupService;
use FreeSense\System\RemoteBackup\RemoteBackupSettings;
use FreeSense\System\RemoteBackup\RemoteFailure;
use FreeSense\System\RemoteBackup\SftpStorage;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/**
 * Diagnostics > Backup & Restore > Remote Backup (pinned diag_backup_remote.php and its edit page). A target receives the
 * whole configuration, so adding or using one takes a full administrator. Secrets are write only.
 */
enum RemoteBackupForm: string implements SystemCommand {
	case Settings = 'saveRemoteBackupSettings';
	case Target = 'saveRemoteBackupTarget';
	case Action = 'runRemoteBackupAction';
	case Scan = 'scanRemoteBackupHost';
	case Browse = 'listRemoteBackups';
	case Download = 'downloadRemoteBackup';
	case Restore = 'restoreRemoteBackup';

	public const string PAGE = '/diagnostics/backup/remote';
	public const string PATH = '/api/v1' . self::PAGE;
	private const string DENIED = 'A backup target receives every password and key. Only an administrator with all pages may use it.';
	private const array LABELS = ['s3_endpoint' => 'Endpoint URL', 's3_region' => 'Region', 's3_bucket' => 'Bucket', 's3_prefix' => 'Prefix',
		's3_access_key' => 'Access key ID', 's3_secret_key' => 'Secret access key', 'dav_url' => 'Folder URL', 'dav_username' => 'Username',
		'dav_password' => 'Password', 'sftp_host' => 'Host', 'sftp_port' => 'Port', 'sftp_username' => 'Username', 'sftp_path' => 'Remote directory',
		'sftp_hostkey' => 'Trusted host key'];

	public function path(): string {
		return self::PATH . '/' . match ($this) {
			self::Settings => 'settings', self::Target => 'target', self::Action => 'action', self::Scan => 'scan', self::Browse => 'browse',
			self::Download => 'download', self::Restore => 'restore',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditRemoteBackup;
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $label, int $max, bool $sensitive = false): array => ['type' => 'string', 'required' => true, 'minBytes' => 0,
			'maxBytes' => $max, 'label' => $label] + ($sensitive ? ['sensitive' => true] : []);
		$number = static fn(string $label, int $max): array => ['type' => 'integer', 'required' => true, 'min' => 0, 'max' => $max, 'label' => $label];
		$id = ['type' => 'string', 'required' => true, 'maxBytes' => 32, 'label' => 'Target'];
		$name = ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 200, 'label' => 'File'];
		$fields = match ($this) {
			self::Settings => ['enable' => $flag('Enable'), 'passphrase' => $text('Encryption passphrase', 256, true),
				'passphrase_confirm' => $text('Confirm', 256, true),
				'frequency' => ['type' => 'enum', 'required' => true, 'choices' => RemoteBackupSettings::FREQUENCIES, 'label' => 'Schedule'],
				'weekday' => $number('Weekday', 6), 'hour' => $number('Hour', 23), 'minute' => $number('Minute', 59),
				'onchange' => $flag('On change'), 'notify_success' => $flag('Notify on success')],
			self::Target => ['id' => $id, 'enable' => $flag('Enable'),
				'type' => ['type' => 'enum', 'required' => true, 'choices' => RemoteBackupSettings::TYPES, 'label' => 'Storage type'],
				'descr' => $text('Description', 128), 'retention' => $text('Keep', 4), 'include_sshkeys' => $flag('SSH host keys'),
				'include_extra' => $flag('Extra data'), 's3_path_style' => $flag('Path-style URLs')]
				+ array_combine(array_keys(self::LABELS), array_map(static fn(string $field, string $label): array =>
					$text($label, $field === 'sftp_hostkey' ? 2048 : 512, in_array($field, RemoteBackupSettings::SECRETS, true)),
					array_keys(self::LABELS), self::LABELS)),
			self::Action => ['id' => $id, 'action' => ['type' => 'enum', 'required' => true, 'choices' => ['run', 'test', 'toggle', 'delete'], 'label' => 'Action']],
			self::Scan => ['sftp_host' => $text('Host', 253), 'sftp_port' => $text('Port', 5)],
			self::Browse => ['id' => $id],
			self::Download => ['id' => $id, 'name' => $name],
			self::Restore => ['id' => $id, 'name' => $name,
				'restorearea' => ['type' => 'enum', 'required' => true, 'label' => 'Restore area',
					'choices' => ['', ...array_map(static fn(BackupArea $area): string => $area->value, BackupArea::cases())]],
				'reboot' => $flag('Reboot after restoring')],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Restore) {
			$schema['confirmation'] = 'Restore the configuration from this remote backup? The current settings are replaced.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** @param ?Closure(string,int): array $scan */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?RemoteBackupService $service = null,
		?RestoreRunner $runner = null, ?Closure $keypair = null, ?Closure $scan = null): array {
		$permit = static fn(DOMDocument $document) => FullAdministrator::permit($document, $authorize, self::DENIED);
		$store->withLockedDocument($permit);
		$service ??= RemoteBackupService::standard($store);
		$edit = static fn(Closure $change): mixed => $store->editDocument(static function (DOMDocument $document) use ($permit, $change): mixed {
			$permit($document);
			return $change($document);
		});
		try {
			switch ($this) {
				case self::Settings:
					$edit(static fn(DOMDocument $document) => RemoteBackupSettings::save($document, $values));
					return ['message' => 'Remote backup settings saved.'];
				case self::Target:
					$keypair ??= static fn(): array => SftpStorage::keypair('freesense-backup@' . BackupBuilder::hostName($store->document()));
					$saved = $edit(static fn(DOMDocument $document): string => RemoteBackupSettings::saveTarget($document, $values, $keypair));
					return ['message' => 'The backup target was saved. Use "Test connection" to check it.', 'id' => $saved];
				case self::Scan:
					foreach (['sftp_host', 'sftp_port'] as $field) {
						if (($error = RemoteBackupSettings::error($field, $values[$field])) !== null) {
							throw new InvalidField($field, $error);
						}
					}
					return ['keys' => ($scan ?? SftpStorage::scan(...))($values['sftp_host'], (int)$values['sftp_port'])];
				case self::Action:
					return $this->action($store, $service, $values, $edit);
				case self::Browse:
					return ['names' => $service->backups(RemoteBackupSettings::target($store->document(), $values['id']))];
				case self::Download:
					return ['name' => $values['name'],
						'data' => base64_encode($service->fetch(RemoteBackupSettings::target($store->document(), $values['id']), $values['name']))];
				case self::Restore:
					$document = $store->document();
					$data = $service->fetch(RemoteBackupSettings::target($document, $values['id']), $values['name']);
					$xml = BackupFile::open($data, RemoteBackupSettings::read($document)['passphrase']);
					return ($runner ?? new RestoreRunner($store))->run($xml, $values['restorearea'] === '' ? null : BackupArea::from($values['restorearea']),
						$values['reboot'], $permit, 'the remote backup ' . $values['name']);
			}
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (RemoteFailure $error) {
			throw new FormError(503, 'remote_failed', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'remote_failed', $error->getMessage());
		}
	}

	private function action(ConfigurationStore $store, RemoteBackupService $service, array $values, Closure $edit): array {
		$id = $values['id'];
		$target = RemoteBackupSettings::target($store->document(), $id);
		switch ($values['action']) {
			case 'delete':
				$edit(static fn(DOMDocument $document) => RemoteBackupSettings::delete($document, $id));
				return ['message' => 'Deleted the backup target. Backups already uploaded to it are kept.'];
			case 'toggle':
				$enabled = $edit(static fn(DOMDocument $document): bool => RemoteBackupSettings::toggle($document, $id));
				return ['message' => $enabled ? 'Backup target enabled.' : 'Backup target disabled.'];
			case 'test':
				return ['message' => $service->test($target)];
			default:
				$result = $service->run($id, true)[$id];
				if ($result['status'] === 'failed') {
					throw new FormError(503, 'remote_failed', $result['message']);
				}
				return ['message' => $result['message']];
		}
	}
}
