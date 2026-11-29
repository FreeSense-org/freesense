<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use FreeSense\System\RemoteBackup\RemoteBackupSettings;

/**
 * Remote backup settings and targets (`remotebackup`) keep their 1.2 form. A target 2.0 could not use is left out and
 * named; nothing here widens access.
 */
final class RemoteBackupConverter implements SectionConverter {
	public function sections(): array {
		return ['remotebackup'];
	}

	public function convert(ImportContext $context): void {
		$source = $context->section('remotebackup');
		if ($source === null) {
			return;
		}
		$target = $context->targetSection('remotebackup');
		$rrd = false;
		foreach (ImportContext::children($source) as $child) {
			if ($child->tagName !== 'backuptarget') {
				$target->appendChild($context->target->importNode($child, true));
				continue;
			}
			$type = ImportContext::text($child, 'type');
			$name = ImportContext::text($child, 'descr') ?: ImportContext::text($child, 'id');
			if (!in_array($type, RemoteBackupSettings::TYPES, true) || preg_match('/\A[A-Za-z0-9]{1,32}\z/D', ImportContext::text($child, 'id')) !== 1) {
				$context->unsupported("Remote backup target \"$name\": its storage type or identifier is not usable.");
				continue;
			}
			$invalid = array_find(RemoteBackupSettings::FIELDS[$type],
				static fn(string $field): bool => $field !== 's3_prefix' && $field !== 'dav_username' && $field !== 'dav_password' && $field !== 'sftp_path'
					&& $field !== 'sftp_hostkey' && RemoteBackupSettings::error($field, ImportContext::text($child, $field)) !== null);
			if ($invalid !== null) {
				$context->unsupported("Remote backup target \"$name\": the setting $invalid is not valid.");
				continue;
			}
			$rrd = $rrd || ImportContext::has($child, 'include_rrd');
			$target->appendChild($context->target->importNode($child, true));
		}
		if ($rrd) {
			$context->note('Remote backups no longer carry graph (RRD) data: 2.0 keeps none.');
		}
		if (ImportContext::has($source, 'enable')) {
			$context->warn('Remote backups are encrypted in the 2.0 format from now on. Run one and check that it uploads.');
		}
	}
}
