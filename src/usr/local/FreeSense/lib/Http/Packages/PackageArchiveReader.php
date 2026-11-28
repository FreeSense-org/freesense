<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\FileAttachment;

interface PackageArchiveReader extends PackagePage {
	public function archive(): FileAttachment;
}
