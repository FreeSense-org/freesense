<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ipsec;

use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Ipsec pages. */
final readonly class IpsecRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([...IpsecTunnelForm::cases(), ...IpsecSettingsForm::cases(), ...IpsecControlForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
