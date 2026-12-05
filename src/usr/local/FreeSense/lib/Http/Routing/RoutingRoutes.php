<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Routing;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Routing pages. */
final readonly class RoutingRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			GatewayStatusView::PAGE => ManagementRoute::Shell,
			GatewayStatusView::GROUP_PAGE => ManagementRoute::Shell,
			GatewayStatusView::HISTORY => ManagementRoute::GatewayHistory,
			GatewayStatusView::PATH => ManagementRoute::GatewayStatus,
			GatewayStatusView::GROUP_PATH => ManagementRoute::GatewayGroupStatus,
			'/assets/status/gateways.js' => ManagementRoute::GatewayStatusScript,
			StaticRoutingForm::PAGE . '/gateways' => ManagementRoute::Shell,
			StaticRoutingForm::PAGE . '/gateways/edit' => ManagementRoute::Shell,
			StaticRoutingForm::PAGE . '/routes' => ManagementRoute::Shell,
			StaticRoutingForm::PAGE . '/routes/edit' => ManagementRoute::Shell,
			StaticRoutingForm::API . '/gateways' => ManagementRoute::Gateways,
			StaticRoutingForm::API . '/gateways/edit' => ManagementRoute::GatewayEditor,
			GatewayGroupForm::PATH => ManagementRoute::GatewayGroups,
			GatewayGroupForm::PATH . '/edit' => ManagementRoute::GatewayGroupEditor,
			'/assets/system/gateway-groups.js' => ManagementRoute::GatewayGroupsScript,
			GatewayGroupForm::PAGE => ManagementRoute::Shell,
			GatewayGroupForm::PAGE . '/edit' => ManagementRoute::Shell,
			StaticRoutingForm::API . '/routes' => ManagementRoute::StaticRoutes,
			StaticRoutingForm::API . '/routes/edit' => ManagementRoute::StaticRouteEditor,
			'/assets/system/static-routing.js' => ManagementRoute::StaticRoutingScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [
			'~\A/system/routing/(?:gateways|routes)/edit/[a-f0-9]{32}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/routing/gateways/edit/[a-f0-9]{32}\z~' => ManagementRoute::GatewayEditor,
			'~\A/api/v1/routing/groups/edit/[a-f0-9]{32}\z~' => ManagementRoute::GatewayGroupEditor,
			'~\A/system/routing/groups/edit/[a-f0-9]{32}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/routing/routes/edit/[a-f0-9]{32}\z~' => ManagementRoute::StaticRouteEditor,
		];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::GatewayStatusScript, 'www/assets/status/gateways.js','text/javascript'],
			[ManagementRoute::StaticRoutingScript, 'www/assets/system/static-routing.js', 'text/javascript'],
			[ManagementRoute::GatewayGroupsScript, 'www/assets/system/gateway-groups.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::GatewayStatus, ManagementRoute::GatewayStatus, ManagementRoute::GatewayHistory],
			[ApiPermission::GatewayGroupStatus, ManagementRoute::GatewayGroupStatus],
			[null, ManagementRoute::GatewayStatusScript, ManagementRoute::GatewayGroupsScript, ManagementRoute::StaticRoutingScript],
			[ApiPermission::Gateways, ManagementRoute::Gateways],
			[ApiPermission::GatewayEditor, ManagementRoute::GatewayEditor],
			[ApiPermission::GatewayGroups, ManagementRoute::GatewayGroups],
			[ApiPermission::GatewayGroupEditor, ManagementRoute::GatewayGroupEditor],
			[ApiPermission::StaticRoutes, ManagementRoute::StaticRoutes],
			[ApiPermission::StaticRouteEditor, ManagementRoute::StaticRouteEditor],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [GatewayStatesForm::OPERATION => new GatewayStatesForm()];
		foreach ([...DynamicGatewayForm::cases(), ...StaticRoutingForm::cases(), ...GatewayGroupForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
