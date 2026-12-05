<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Auth\ApiIdentity;

/**
 * A package page whose behaviour depends on a strong grant of the caller (PrivilegeCatalog::STRONG). The registration hands over the
 * authenticated identity before it reads or executes; a page that never receives one must act as if the caller holds no strong grant.
 */
interface IdentityAwarePackagePage extends PackagePage {
	public function forIdentity(ApiIdentity $identity): static;
}
