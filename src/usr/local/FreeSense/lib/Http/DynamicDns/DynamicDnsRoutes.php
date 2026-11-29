<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\DynamicDns;

use FreeSense\Http\FeatureRoutes;

/* The Dynamic DNS pages and their scripts are catalogue pages (ServicesPages); only the commands are registered here. */
final readonly class DynamicDnsRoutes implements FeatureRoutes {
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
		foreach ([...DynamicDnsForm::cases(), ...Rfc2136Form::cases(), ...CheckIpForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
