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
use FreeSense\System\Ha\HaStandbyState;
use FreeSense\System\Ha\HaSyncStatus;
use FreeSense\System\Ha\SyncSections;

/* Read operation of System > High Availability Sync: the saved values (never the password), the interface and section choices, the last test and
 * synchronization, and what this firewall last received from its peer. */
final readonly class HaSyncPage implements PageReader {
	public function __construct(private HaSyncStatus $status = new HaSyncStatus(), private HaStandbyState $standby = new HaStandbyState()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$sections = [];
		foreach (SyncSections::standard()->all() as $flag => $section) {
			$sections[] = ['name' => $flag, 'label' => $section->label, 'caption' => $section->caption];
		}
		$interfaces = [];
		foreach (InterfaceBinding::diagnosticAssignments($document) as $role => $device) {
			$interfaces[] = ['role' => $role, 'device' => $device];
		}
		return new ManagementResponse(200, ['data' => HaSyncSettings::draft($document) + [
			'interfaces' => $interfaces, 'sections' => $sections, 'status' => $this->status->read(),
			'received' => array_intersect_key($this->standby->read(), ['at' => 0, 'results' => 0, 'verify' => 0]),
			'sending' => HaSyncSettings::read($document)->syncEnabled()]]);
	}
}
