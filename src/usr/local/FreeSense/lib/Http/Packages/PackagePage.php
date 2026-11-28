<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use DOMDocument;

/* Optional Package providers expose state and explicitly registered administrative commands. */
interface PackagePage {
	public function values(): array;
	public function execute(string $operation, array $fields, DOMDocument $doc): array;
}
