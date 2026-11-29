<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Dhcp pages. */
final readonly class DhcpRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/assets/services/router-advertisement.js' => ManagementRoute::RouterAdvertisementScript,
			DhcpLeaseView::PAGE => ManagementRoute::Shell,
			DhcpLeaseView::PATH => ManagementRoute::DhcpLeases,
			'/assets/status/dhcp-leases.js' => ManagementRoute::DhcpLeasesScript,
			DhcpRegistrationForm::PAGE => ManagementRoute::Shell,
			DhcpRegistrationForm::PATH => ManagementRoute::DhcpRegistration,
			'/assets/services/dhcp-mappings.js' => ManagementRoute::DhcpMappingsScript,
			'/assets/services/dhcp-server.js' => ManagementRoute::DhcpServerScript,
			RouterAdvertisementForm::PAGE => ManagementRoute::Shell,
			RouterAdvertisementForm::PATH => ManagementRoute::RouterAdvertisement,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [
			'~\A/services/router-advertisement/opt[1-9][0-9]{0,28}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/services/router-advertisement/opt[1-9][0-9]{0,28}\z~' => ManagementRoute::RouterAdvertisement,
			'~\A/services/dhcp/' . DhcpServerForm::ROLE . '(?:/mappings(?:/edit(?:/[a-f0-9]{32})?)?)?\z~' => ManagementRoute::Shell,
			'~\A/api/v1/services/dhcp/' . DhcpServerForm::ROLE . '\z~' => ManagementRoute::DhcpServer,
			'~\A/api/v1/services/dhcp/' . DhcpServerForm::ROLE . '/mappings\z~' => ManagementRoute::DhcpMappings,
			'~\A/api/v1/services/dhcp/' . DhcpServerForm::ROLE . '/mappings/edit(?:/[a-f0-9]{32})?\z~' => ManagementRoute::DhcpMappingEditor,
		];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::RouterAdvertisementScript, 'www/assets/services/router-advertisement.js', 'text/javascript'],
			[ManagementRoute::DhcpLeasesScript, 'www/assets/status/dhcp-leases.js', 'text/javascript'],
			[ManagementRoute::DhcpMappingsScript, 'www/assets/services/dhcp-mappings.js', 'text/javascript'],
			[ManagementRoute::DhcpServerScript, 'www/assets/services/dhcp-server.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::DhcpLeases, ManagementRoute::DhcpLeases],
			[null, ManagementRoute::DhcpLeasesScript, ManagementRoute::RouterAdvertisementScript, ManagementRoute::DhcpMappingsScript,
				ManagementRoute::DhcpServerScript],
			[ApiPermission::Dhcp, ManagementRoute::DhcpServer, ManagementRoute::DhcpMappings],
			[ApiPermission::DhcpMappingEditor, ManagementRoute::DhcpMappingEditor],
			[ApiPermission::DhcpRegistration, ManagementRoute::DhcpRegistration],
			[ApiPermission::RouterAdvertisement, ManagementRoute::RouterAdvertisement],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [
			'saveDhcpRegistration' => new DhcpRegistrationForm(),
			'saveDhcpServer' => new DhcpServerForm(),
			DhcpApplyForm::OPERATION => new DhcpApplyForm(),
			DhcpSettingsForm::OPERATION => new DhcpSettingsForm(),
		];
		foreach ([
			...RouterAdvertisementForm::cases(),
			...Dhcp6Form::cases(),
			...Dhcp6SettingsForm::cases(),
			...Dhcp6LeaseForm::cases(),
			...RelayForm::cases(),
			...Relay6Form::cases(),
			...StaticMappingForm::cases(),
			...DhcpPoolForm::cases(),
			...DhcpLeaseForm::cases(),
		] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
