<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\Relay;
use FreeSense\Dhcp\RelaySettings;
use FreeSense\System\PrivateServiceState;
use Throwable;

/* Read operation of Services > DHCP Relay and Services > DHCPv6 Relay. */
final readonly class RelayPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$family = str_starts_with($path, '/api/v1' . RelayForm::PAGE6) ? 6 : 4;
		$service = 'unavailable';
		if (PHP_OS === 'FreeBSD') {
			$directory = getenv('FREESENSE_DHCRELAY' . $family . '_DIR') ?: '/var/run/freesense-dhcrelay' . $family;
			try {
				$state = PrivateServiceState::absent($directory) ? null : new PrivateServiceState($directory);
				$service = $state === null ? 'stopped' : ($state->exclusive(static fn(): bool => (new Relay($state, $family))->running()) ? 'running' : 'stopped');
			} catch (Throwable) {
				$service = 'unavailable';
			}
		}
		return new ManagementResponse(200, ['data' => RelaySettings::read($document, $family) + [
			'family' => $family, 'service' => $service, 'availableInterfaces' => RelaySettings::interfaces($document, $family),
			'carpChoices' => RelaySettings::carpChoices($document, $family)]]);
	}
}
