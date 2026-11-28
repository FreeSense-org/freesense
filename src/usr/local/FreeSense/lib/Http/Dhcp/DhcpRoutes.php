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
			'/services/dhcp/lan' => ManagementRoute::Shell,
			'/assets/services/router-advertisement.js' => ManagementRoute::RouterAdvertisementScript,
			DhcpLeaseView::PAGE => ManagementRoute::Shell,
			DhcpLeaseView::PATH => ManagementRoute::DhcpLeases,
			'/assets/status/dhcp-leases.js' => ManagementRoute::DhcpLeasesScript,
			'/api/v1/services/dhcp/lan' => ManagementRoute::LanDhcp,
			StaticMappingForm::PAGE => ManagementRoute::Shell,
			StaticMappingForm::PAGE . '/edit' => ManagementRoute::Shell,
			StaticMappingForm::PATH => ManagementRoute::DhcpMappings,
			DhcpRegistrationForm::PAGE => ManagementRoute::Shell,
			DhcpRegistrationForm::PATH => ManagementRoute::DhcpRegistration,
			StaticMappingForm::PATH . '/edit' => ManagementRoute::DhcpMappingEditor,
			'/assets/services/dhcp-mappings.js' => ManagementRoute::DhcpMappingsScript,
			RouterAdvertisementForm::PAGE => ManagementRoute::Shell,
			RouterAdvertisementForm::PATH => ManagementRoute::RouterAdvertisement,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [
			'~\A/services/router-advertisement/opt[1-9][0-9]{0,28}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/services/router-advertisement/opt[1-9][0-9]{0,28}\z~' => ManagementRoute::RouterAdvertisement,
			'~\A/services/dhcp/lan/mappings/edit/[a-f0-9]{32}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/services/dhcp/lan/mappings/edit/[a-f0-9]{32}\z~' => ManagementRoute::DhcpMappingEditor,
		];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::RouterAdvertisementScript, 'www/assets/services/router-advertisement.js', 'text/javascript'],
			[ManagementRoute::DhcpLeasesScript, 'www/assets/status/dhcp-leases.js', 'text/javascript'],
			[ManagementRoute::DhcpMappingsScript, 'www/assets/services/dhcp-mappings.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::DhcpLeases, ManagementRoute::DhcpLeases],
			[null, ManagementRoute::DhcpLeasesScript, ManagementRoute::RouterAdvertisementScript, ManagementRoute::DhcpMappingsScript],
			[ApiPermission::Dhcp, ManagementRoute::LanDhcp, ManagementRoute::DhcpMappings],
			[ApiPermission::DhcpMappingEditor, ManagementRoute::DhcpMappingEditor],
			[ApiPermission::DhcpRegistration, ManagementRoute::DhcpRegistration],
			[ApiPermission::RouterAdvertisement, ManagementRoute::RouterAdvertisement],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [
			'saveDhcpRegistration' => new DhcpRegistrationForm(),
			'saveLanDhcp' => new LanDhcpForm(),
			LanDhcpApplyForm::OPERATION => new LanDhcpApplyForm(),
		];
		foreach ([
			...RouterAdvertisementForm::cases(),
			...Dhcp6Form::cases(),
			...Dhcp6SettingsForm::cases(),
			...Dhcp6LeaseForm::cases(),
			...RelayForm::cases(),
			...Relay6Form::cases(),
			...StaticMappingForm::cases(),
		] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
