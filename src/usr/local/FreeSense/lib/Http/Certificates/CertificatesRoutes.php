<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Certificates pages. */
final readonly class CertificatesRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/assets/system/certificates-common.js' => ManagementRoute::CertificatesScript,
			'/assets/system/certificates.css' => ManagementRoute::CertificatesStyles,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::CertificatesScript, 'www/assets/system/certificates-common.js', 'text/javascript'],
			[ManagementRoute::CertificatesStyles, 'www/assets/system/certificates.css', 'text/css'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[null, ManagementRoute::CertificatesScript, ManagementRoute::CertificatesStyles],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([...AuthorityForm::cases(), ...CertificateForm::cases(), ...CrlForm::cases(), ...RenewForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
