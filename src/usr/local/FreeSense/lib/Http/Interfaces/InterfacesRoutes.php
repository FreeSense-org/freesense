<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Interfaces pages. */
final readonly class InterfacesRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/interfaces/wan' => ManagementRoute::Shell,
			'/interfaces/ipv6' => ManagementRoute::Shell,
			NicStatusRoutes::LIST_PATH => ManagementRoute::Interfaces,
			'/dashboard/interfaces' => ManagementRoute::InterfaceWidget,
			'/api/v1/interfaces/ipv6' => ManagementRoute::StaticIpv6Settings,
			NicSettingsForm::PAGE => ManagementRoute::Shell,
			NicSettingsForm::PAGE . '/profile' => ManagementRoute::Shell,
			NicSettingsForm::PATH => ManagementRoute::NicSettings,
			NicSettingsForm::PATH . '/profile' => ManagementRoute::NicSettingsProfile,
			'/assets/interfaces/nic-settings.js' => ManagementRoute::NicSettingsScript,
			'/assets/interfaces/devices.js' => ManagementRoute::InterfaceDevicesScript,
			'/assets/interfaces/nic-settings.css' => ManagementRoute::NicSettingsStyles,
			'/assets/interfaces/interface-ipv6.js' => ManagementRoute::InterfaceIpv6Script,
			'/assets/interfaces/interface-link.js' => ManagementRoute::InterfaceLinkScript,
			'/assets/interfaces/interface-wireless.js' => ManagementRoute::InterfaceWirelessScript,
			'/api/v1/interfaces/wan' => ManagementRoute::WanSettings,
			InterfaceGroupForm::PAGE => ManagementRoute::Shell,
			InterfaceGroupForm::PAGE . '/edit' => ManagementRoute::Shell,
			InterfaceGroupForm::PATH => ManagementRoute::InterfaceGroups,
			InterfaceGroupForm::PATH . '/edit' => ManagementRoute::InterfaceGroupEditor,
			'/assets/interfaces/groups.js' => ManagementRoute::InterfaceGroupsScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [
			'~\A/interfaces/groups/edit/[a-f0-9]{32}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/interfaces/groups/edit/[a-f0-9]{32}\z~' => ManagementRoute::InterfaceGroupEditor,
			'~\A/api/v1/status/nics/[A-Za-z0-9_-]{1,64}\z~' => ManagementRoute::InterfaceDetail,
			NicSettingsView::ADAPTER_PATTERN => ManagementRoute::NicSettingsAdapter,
		];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::InterfaceGroupsScript, 'www/assets/interfaces/groups.js', 'text/javascript'],
			[ManagementRoute::NicSettingsScript, 'www/assets/interfaces/nic-settings.js', 'text/javascript'],
			[ManagementRoute::NicSettingsStyles, 'www/assets/interfaces/nic-settings.css', 'text/css'],
			[ManagementRoute::InterfaceDevicesScript, 'www/assets/interfaces/devices.js', 'text/javascript'],
			[ManagementRoute::InterfaceIpv6Script, 'www/assets/interfaces/interface-ipv6.js', 'text/javascript'],
			[ManagementRoute::InterfaceLinkScript, 'www/assets/interfaces/interface-link.js', 'text/javascript'],
			[ManagementRoute::InterfaceWirelessScript, 'www/assets/interfaces/interface-wireless.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::Interfaces, ManagementRoute::Interfaces, ManagementRoute::InterfaceDetail, ManagementRoute::InterfaceWidget],
			[ApiPermission::WanSettings, ManagementRoute::WanSettings],
			[ApiPermission::InterfaceGroups, ManagementRoute::InterfaceGroups],
			[ApiPermission::InterfaceGroupEditor, ManagementRoute::InterfaceGroupEditor],
			[ApiPermission::StaticIpv6Settings, ManagementRoute::StaticIpv6Settings],
			[ApiPermission::NicSettings, ManagementRoute::NicSettings, ManagementRoute::NicSettingsAdapter, ManagementRoute::NicSettingsProfile],
			[null, ManagementRoute::NicSettingsScript, ManagementRoute::NicSettingsStyles, ManagementRoute::InterfaceGroupsScript,
				ManagementRoute::InterfaceIpv6Script, ManagementRoute::InterfaceLinkScript, ManagementRoute::InterfaceDevicesScript, ManagementRoute::InterfaceWirelessScript],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [
			'saveWanAddress' => new WanAddressForm(),
			'saveStaticIpv6' => new StaticIpv6Form(),
		];
		foreach ([
			...InterfaceAssignmentForm::cases(),
			...InterfaceSettingsForm::cases(),
			...Dhcp4ClientForm::cases(),
			...Dhcp6ClientForm::cases(),
			...InterfaceGroupForm::cases(),
			...NicSettingsForm::cases(),
			...PppForm::cases(),
			...VlanForm::cases(),
			...QinqForm::cases(),
			...WirelessForm::cases(),
			...WirelessSettingsForm::cases(),
			...WirelessStatusForm::cases(),
			...VxlanForm::cases(),
			...GreForm::cases(),
			...GifForm::cases(),
			...BridgeForm::cases(),
			...LaggForm::cases(),
			...\FreeSense\Http\Firewall\CarpStatusForm::cases(),
			...InterfaceStatusForm::cases(),
		] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
