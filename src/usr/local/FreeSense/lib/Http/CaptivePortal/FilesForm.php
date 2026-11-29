<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalFiles;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;

/** The File Manager tab: files served by the zone's portal, 1 MiB in all. */
enum FilesForm: string implements SystemCommand {
	case Upload = 'uploadCaptivePortalFile';
	case Remove = 'removeCaptivePortalFile';

	public const string PAGE = '/services/captive-portal/files';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Upload ? '' : '/remove');
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditCaptivePortalFiles;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = PortalChange::identity();
		if ($this === self::Upload) {
			$fields['file'] = ['type' => 'file', 'required' => true, 'label' => 'File', 'format' => 'filename', 'maxNameBytes' => 240,
				'maxFiles' => 1, 'maxBytes' => PortalFiles::TOTAL_BYTES, 'maxTotalBytes' => PortalFiles::TOTAL_BYTES, 'allowEmpty' => false];
		} else {
			$fields['name'] = ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 255, 'label' => 'File'];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => $this === self::Upload ? 'multipart' : 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		if ($this === self::Remove) {
			return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($values): array {
				PortalFiles::remove($doc, $zone, (string)$values['name']);
				return [];
			}, 'File deleted.');
		}
		$stream = $values['file']->open();
		try {
			$bytes = (string)stream_get_contents($stream, PortalFiles::TOTAL_BYTES + 1);
		} finally {
			fclose($stream);
		}
		return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($values, $bytes): array {
			return ['name' => PortalFiles::add($doc, $zone, $values['file']->filename, $bytes)];
		}, 'File uploaded.');
	}

	public static function listing(DOMDocument $doc, string $zone): ManagementResponse {
		return new ManagementResponse(200, ['data' => ['zone' => $zone, 'descr' => PortalConfig::text(PortalConfig::zone($doc, $zone), 'descr'),
			'revision' => PortalConfig::revision($doc, $zone), 'rows' => PortalFiles::listing($doc, $zone),
			'remaining' => PortalFiles::remaining($doc, $zone), 'total' => PortalFiles::TOTAL_BYTES]]);
	}
}
