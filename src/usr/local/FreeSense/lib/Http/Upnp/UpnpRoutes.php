<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Upnp;

use FreeSense\Http\FeatureRoutes;

/* Commands of the UPnP pages; the pages themselves are in the page catalogue. */
final readonly class UpnpRoutes implements FeatureRoutes {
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
		foreach ([...UpnpForm::cases(), ...UpnpMappingsForm::cases()] as $form) $commands[$form->value] = $form;
		return $commands;
	}
}
