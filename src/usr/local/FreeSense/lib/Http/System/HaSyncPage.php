<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Ha\HaSyncSettings;
use FreeSense\System\Ha\HaSyncStatus;
use FreeSense\System\Ha\SyncSections;

/* Read operation of System > High Availability Sync: the saved values (never the password), the interface and section choices, and the last test and sync. */
final readonly class HaSyncPage implements PageReader {
	public function __construct(private HaSyncStatus $status = new HaSyncStatus()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$sections = [];
		$hidden = 0;
		foreach (SyncSections::standard()->all() as $flag => $section) {
			$section->built() ? $sections[] = ['name' => $flag, 'label' => $section->label, 'caption' => $section->caption] : ++$hidden;
		}
		$interfaces = [];
		foreach (InterfaceBinding::diagnosticAssignments($document) as $role => $device) {
			$interfaces[] = ['role' => $role, 'device' => $device];
		}
		return new ManagementResponse(200, ['data' => HaSyncSettings::draft($document) + [
			'interfaces' => $interfaces, 'sections' => $sections, 'unavailableSections' => $hidden, 'status' => $this->status->read(),
			'sending' => HaSyncSettings::read($document)->syncEnabled()]]);
	}
}
