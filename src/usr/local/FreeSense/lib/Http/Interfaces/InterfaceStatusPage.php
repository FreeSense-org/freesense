<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Network\Nic\NicStatus;
use FreeSense\Network\Nic\NicStatusFactory;
use RuntimeException;

/**
 * Status > Interfaces: every enabled interface with its link, addresses, gateway, packet and byte counters (pass and block),
 * errors, collisions, adapter counters, DHCP, PPP and LAGG state. The lease and link actions are the commands of
 * InterfaceStatusForm and Dhcp6ClientForm.
 */
final readonly class InterfaceStatusPage implements PageReader {
	/** @param ?Closure(DOMDocument): NicStatus $status */
	public function __construct(private ?Closure $status = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$status = $this->status === null ? NicStatusFactory::fromDocument($document) : ($this->status)($document);
		try {
			$interfaces = [];
			foreach ($status->names() as $name) {
				$detail = $status->detail($name);
				if ($detail !== null) {
					$interfaces[] = $detail;
				}
			}
		} catch (RuntimeException) {
			return ManagementResponse::error(503, 'status_unavailable', 'The interface status could not be read.');
		}
		return new ManagementResponse(200, ['data' => ['interfaces' => $interfaces, 'time' => time()]]);
	}
}
