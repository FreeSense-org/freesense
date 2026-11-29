<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\WakeOnLan;

use FreeSense\Http\FeatureRoutes;

/* The Wake-on-LAN page and its script are catalogue pages (ServicesPages); only its commands are registered here. */
final readonly class WakeOnLanRoutes implements FeatureRoutes {
	public function paths(): array {
		return [];
	}

	public function patterns(): array {
		return [];
	}

	public function assets(): array {
		return [];
	}

	public function grants(): array {
		return [];
	}

	public function commands(): array {
		$commands = [];
		foreach (WakeOnLanForm::cases() as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
