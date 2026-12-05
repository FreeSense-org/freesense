<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the OpenVpn pages. */
final readonly class OpenVpnRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/assets/vpn/openvpn-editor.js' => ManagementRoute::OpenVpnEditorScript,
			'/assets/status/openvpn-widget.js' => ManagementRoute::OpenVpnWidgetScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::OpenVpnEditorScript, 'www/assets/vpn/openvpn-editor.js', 'text/javascript'],
			[ManagementRoute::OpenVpnWidgetScript, 'www/assets/status/openvpn-widget.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[null, ManagementRoute::OpenVpnEditorScript, ManagementRoute::OpenVpnWidgetScript],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([...OpenVpnServerForm::cases(), ...OpenVpnClientForm::cases(), ...OpenVpnOverrideForm::cases(), ...OpenVpnWizardForm::cases(), ...OpenVpnStatusForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
