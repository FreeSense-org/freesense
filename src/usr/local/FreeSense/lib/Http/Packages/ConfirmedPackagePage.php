<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use DOMDocument;
use FreeSense\Firewall\Activation\SavedCandidate;

/* Package operations that activate services against confirmed System policy. */
interface ConfirmedPackagePage extends PackagePage {
	public function executeConfirmed(string $operation, array $fields, DOMDocument $doc, SavedCandidate $active): array;
}
