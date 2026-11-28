<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\FileAttachment;

/** Installed packages opt into file reads separately from their administrative commands. */
interface PackageFileReader extends PackagePage {
	public function download(string $filename): ?FileAttachment;
}
