<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

/**
 * A package could not do what was asked, for a reason the operator can act on and that no single field carries. The
 * message is shown as it is: the package writes it, and it never holds protected values or native diagnostics.
 */
final class PackageRefused extends \InvalidArgumentException {}
