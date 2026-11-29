<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use DOMDocument;
use FreeSense\Config\Backup\BackupArea;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\RemoteBackup\RemoteBackupService;
use FreeSense\System\RemoteBackup\RemoteBackupSettings;
use FreeSense\System\RemoteBackup\SftpStorage;

/* Read operation of the Remote Backup page. The passphrase, secrets and private keys never leave the configuration. */
final readonly class RemoteBackupPage implements PageReader {
	public function __construct(private ?RemoteBackupService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$settings = RemoteBackupSettings::read($document);
		$state = ($this->service ?? RemoteBackupService::standard($store))->state();
		$targets = [];
		foreach (RemoteBackupSettings::targets($document) as $target) {
			$last = $state[$target['id']] ?? [];
			$view = array_diff_key($target, array_flip([...RemoteBackupSettings::SECRETS, 'sftp_privkey']));
			foreach (RemoteBackupSettings::SECRETS as $secret) {
				$view['has_' . $secret] = $target[$secret] !== '';
			}
			$view['fingerprint'] = SftpStorage::fingerprint($target['sftp_hostkey']) ?? '';
			$view['last_success'] = isset($last['last_success']) ? date('Y-m-d H:i', (int)$last['last_success']) : '';
			$view['last_file'] = (string)($last['last_file'] ?? '');
			$view['last_error'] = (string)($last['last_error'] ?? '');
			$view['attempted'] = isset($last['last_attempt']);
			$targets[] = $view;
		}
		$areas = array_map(static fn(BackupArea $area): array => ['value' => $area->value, 'label' => $area->label()], BackupArea::cases());
		unset($settings['passphrase']);
		return new ManagementResponse(200, ['data' => ['settings' => $settings
			+ ['hasPassphrase' => RemoteBackupSettings::read($document)['passphrase'] !== ''], 'targets' => $targets, 'areas' => $areas]]);
	}
}
