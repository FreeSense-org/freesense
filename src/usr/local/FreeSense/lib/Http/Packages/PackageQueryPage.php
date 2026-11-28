<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

/** Provides an authorized, validated read query on a package detail route. */
interface PackageQueryPage extends PackagePage {
	public function queryValues(array $query): array;
}
