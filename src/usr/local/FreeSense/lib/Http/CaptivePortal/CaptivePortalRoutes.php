<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Captive Portal pages. */
final readonly class CaptivePortalRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return ['/assets/services/captive-portal-common.js' => ManagementRoute::CaptivePortalScript];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [[ManagementRoute::CaptivePortalScript, 'www/assets/services/captive-portal-common.js', 'text/javascript']];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [[null, ManagementRoute::CaptivePortalScript]];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([...ZonesForm::cases(), ...ConfigurationForm::cases(), ...MacForm::cases(), ...AllowedIpForm::cases(), ...AllowedHostnameForm::cases(), ...VoucherForm::cases(), ...HaForm::cases(),
			...FilesForm::cases(), ...StatusForm::cases(),
			...VoucherTestForm::cases(), ...VoucherExpireForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
