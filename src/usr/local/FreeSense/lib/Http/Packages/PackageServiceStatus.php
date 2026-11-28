<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

/** A package may expose its service state without disclosing its settings. */
interface PackageServiceStatus extends PackagePage {
	public function serviceState(): string;
}
