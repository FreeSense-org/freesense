<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Nic\NicApplier;
use FreeSense\Network\Nic\NicInventory;
use FreeSense\Network\Nic\NicSettingsOperations;
use FreeSense\Network\Nic\NicSettingsService;

/** The three NIC Settings reads. The caller has already authorized the page grant. */
final class NicSettingsView {
	public const string ADAPTER_PATTERN = '~\A' . NicSettingsForm::PATH . '/adapter/(nic_[a-z0-9]{1,24}(?:_[a-z0-9]{1,24}){0,7})\z~';

	public static function service(ConfigurationStore $store): NicSettingsOperations {
		$inventory = new NicInventory();
		return new NicSettingsService($store, $inventory, new NicApplier($inventory));
	}

	public static function read(ManagementRoute $route, string $path, NicSettingsOperations $service): ManagementResponse {
		try {
			return match ($route) {
				ManagementRoute::NicSettings => new ManagementResponse(200, ['data' => $service->inventory()]),
				ManagementRoute::NicSettingsProfile => new ManagementResponse(200, ['data' => $service->profile()]),
				ManagementRoute::NicSettingsAdapter => self::adapter($service, $path),
				default => throw new \LogicException('Not a NIC Settings read.'),
			};
		} catch (\RuntimeException) {
			return ManagementResponse::error(503, 'nic_unavailable', 'The network adapters could not be inspected. Try again.');
		}
	}

	private static function adapter(NicSettingsOperations $service, string $path): ManagementResponse {
		if (!preg_match(self::ADAPTER_PATTERN, $path, $match)) {
			return ManagementResponse::error(404, 'not_found', 'No such network adapter.');
		}
		try {
			return new ManagementResponse(200, ['data' => $service->adapter($match[1])]);
		} catch (\OutOfBoundsException | \InvalidArgumentException) {
			return ManagementResponse::error(404, 'not_found', 'No such network adapter.');
		}
	}
}
