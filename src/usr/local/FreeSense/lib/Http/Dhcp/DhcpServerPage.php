<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use DOMDocument;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dhcp\ServerInterfaces;
use FreeSense\Dhcp\ServerRelayExclusion;

/* Read operations of Services > DHCP Server: the interface tabs and the selected interface's settings. */
final class DhcpServerPage {
	/** `/api/v1/services/dhcp/<role>` */
	public static function read(DOMDocument $document, string $path): ManagementResponse {
		$role = basename($path);
		return new ManagementResponse(200, ['data' => self::tabs($document, $role) + ScopeSettings::draft($document, $role) + [
			'checks' => (new DhcpServerForm())->checks($document, $role),
			'relayEnabled' => ServerRelayExclusion::relayEnabled($document, 4),
		]]);
	}

	/** The interface tabs every view of one interface shows. An interface that is neither served nor saved has no page. */
	public static function tabs(DOMDocument $document, string $role): array {
		$offered = ServerInterfaces::offered($document);
		$saved = ScopeSettings::all($document);
		if (!isset($offered[$role]) && !isset($saved[$role]) && $role !== 'lan') {
			throw new FormError(404, 'not_found', 'The DHCP server is not offered on this interface.');
		}
		$tabs = [];
		foreach ($offered as $name => $facts) {
			$tabs[] = ['interface' => $name, 'label' => $facts['label'], 'enabled' => ($saved[$name] ?? null)?->enabled ?? false];
		}
		return ['interface' => $role, 'label' => ServerInterfaces::label($document, $role), 'offered' => isset($offered[$role]),
			'interfaces' => $tabs, 'mappingCount' => count(($saved[$role] ?? null)?->reservations ?? [])];
	}
}
