<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Diagnostics\SnapshotCollector;

/** Read operation of a device page: the list at the page path, one editor (with its choices) below it. */
abstract readonly class DevicePage implements PageReader {
	public const string KIND = '';

	public function __construct(private ?SnapshotCollector $collector = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$kind = DeviceCatalog::kind(static::KIND);
		[$title, $singular] = $kind->titles();
		$records = DeviceCatalog::records($document, $kind);
		$data = ['revision' => DeviceCatalog::revision($document), 'title' => $title, 'singular' => $singular];
		if (preg_match('~/edit(?:/([0-9]{1,4}))?\z~', $path, $match) === 1) {
			$id = $match[1] ?? null;
			if ($id !== null && !isset($records[(int)$id])) {
				return ManagementResponse::error(404, 'not_found', 'The selected entry is unavailable.');
			}
			$previous = $id === null ? null : $records[(int)$id];
			$observed = ($this->collector ?? new SnapshotCollector())->collect()->devices;
			return new ManagementResponse(200, ['data' => $data + ['id' => $id, 'values' => $kind->values($previous),
				'choices' => (object)$kind->choices($previous, $document, $observed),
				'name' => $previous === null ? '' : $kind->names($previous)[0]]]);
		}
		$rows = [];
		foreach ($records as $index => $record) {
			$names = $kind->names($record);
			$uses = [];
			foreach ($names as $name) {
				array_push($uses, ...DeviceCatalog::usage($document, $name, $names));
			}
			$rows[] = ['id' => (string)$index, 'name' => $names[0], 'cells' => $kind->cells($record, $document),
				'uses' => array_values(array_unique($uses))];
		}
		return new ManagementResponse(200, ['data' => $data + ['columns' => $kind->columns(), 'rows' => $rows]]);
	}
}
