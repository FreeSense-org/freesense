<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FileAttachment;
use FreeSense\Http\IdentityPageReader;
use FreeSense\Http\ManagementResponse;
use FreeSense\Network\Diagnostics\Capture\PacketCapture;
use RuntimeException;

/**
 * Read operations of Diagnostics > Packet Capture: the state and the stored capture's facts, the decoded text at /output and
 * the capture file at /download. The last two show captured traffic and, like starting a capture, need the write grant.
 */
final readonly class PacketCapturePage implements IdentityPageReader {
	public function __construct(private ?PacketCapture $capture = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		// Without a known caller only the state is answered, never the captured packets.
		return $this->state($document);
	}

	public function readFor(ConfigurationStore $store, DOMDocument $document, string $path, array $query, ApiIdentity $identity): ManagementResponse {
		if ($path === '/api/v1' . PacketCaptureForm::PAGE) return $this->state($document);
		$output = $path === '/api/v1' . PacketCaptureForm::PAGE . '/output';
		if (!$output && $path !== '/api/v1' . PacketCaptureForm::PAGE . '/download') {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		if (!$identity->allows(ApiPermission::RunPacketCapture)) {
			return ManagementResponse::error(403, 'forbidden', 'The credential cannot read packet captures.');
		}
		$capture = $this->capture ?? new PacketCapture();
		if ($output) {
			try {
				return new ManagementResponse(200, ['data' => $capture->view($query['viewdetail'] ?? 'normal', $query['viewtype'] ?? 'default',
					($query['lookup'] ?? '0') === '1')]);
			} catch (RuntimeException $error) {
				return ManagementResponse::error(503, 'capture_failed', $error->getMessage());
			}
		}
		$file = $capture->download();
		if ($file === null || ($query['filename'] ?? '') !== $file[2]) {
			if ($file !== null) fclose($file[0]);
			return ManagementResponse::error(404, 'not_found', 'That capture no longer exists.');
		}
		return ManagementResponse::attachment(new FileAttachment($file[2], $file[1], $file[0]));
	}

	private function state(DOMDocument $document): ManagementResponse {
		$capture = $this->capture ?? new PacketCapture();
		return new ManagementResponse(200, ['data' => $capture->status() + ['installed' => $capture->installed(),
			'interfaces' => (object)$capture->interfaces($document), 'defaults' => PacketCaptureForm::defaults(),
			'details' => PacketCapture::DETAILS, 'types' => PacketCapture::TYPES,
			'maxDownloadBytes' => PacketCapture::MAX_MEGABYTES * 1048576]]);
	}
}
