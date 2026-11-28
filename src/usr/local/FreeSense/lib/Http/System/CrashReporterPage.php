<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Crash\CrashReader;

/**
 * Read operation of Diagnostics > Crash Reporter: the list of local crash files, and one file at /file/{id} for a download.
 * The file arrives as base64 in the JSON envelope (the browser saves it); the page never shows dump contents.
 */
final readonly class CrashReporterPage implements PageReader {
	public function __construct(private ?CrashReader $reader = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$reader = $this->reader ?? new CrashReader();
		if ($path === CrashReporterForm::PATH) {
			return new ManagementResponse(200, ['data' => ['files' => $reader->files(), 'revision' => $reader->revision(),
				'maxDownloadBytes' => CrashReader::MAX_READ_BYTES]]);
		}
		$prefix = CrashReporterForm::PATH . '/file/';
		if (str_starts_with($path, $prefix)) {
			try {
				$file = $reader->read(substr($path, strlen($prefix)));
			} catch (DomainException $error) {
				return ManagementResponse::error(422, 'too_large', $error->getMessage());
			}
			return $file === null ? ManagementResponse::error(404, 'not_found', 'That file no longer exists.')
				: new ManagementResponse(200, ['data' => ['name' => $file['name'], 'size' => $file['size'], 'mtime' => $file['mtime'],
					'contentBase64' => base64_encode($file['content'])]]);
		}
		return ManagementResponse::error(404, 'not_found', 'No such resource.');
	}
}
