<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\Dhcp6Interfaces;
use FreeSense\Dhcp\Dhcp6Settings;
use FreeSense\Dhcp\Dhcp6Service;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;
use Throwable;

/* Read operation of Services > DHCPv6 Server: the interface tabs, the selected interface (?if=role) and the service state. */
final readonly class Dhcp6Page implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$offered = Dhcp6Interfaces::offered($document);
		$tabs = array_values(array_map(static fn(array $row): array => ['interface' => $row['role'], 'label' => $row['label'], 'mode' => $row['mode']], $offered));
		$role = $query['if'] ?? array_key_first($offered);
		$data = ['interfaces' => $tabs, 'service' => self::service(), 'selected' => null];
		if ($role !== null) {
			try {
				$data['selected'] = Dhcp6Settings::snapshot($document, $role);
			} catch (InvalidArgumentException) {
				return ManagementResponse::error(404, 'not_found', 'The DHCPv6 Server is not offered on this interface.');
			}
		}
		return new ManagementResponse(200, ['data' => $data]);
	}

	public static function service(): string {
		if (PHP_OS !== 'FreeBSD') {
			return 'unavailable';
		}
		$directory = getenv('FREESENSE_KEA6_DIR') ?: '/var/db/freesense-kea6';
		if (PrivateServiceState::absent($directory)) {
			return 'stopped';
		}
		try {
			$state = new PrivateServiceState($directory);
			return $state->exclusive(static fn(): string => (new Dhcp6Service($state))->running() ? 'running' : 'stopped');
		} catch (Throwable) {
			return 'unavailable';
		}
	}
}
