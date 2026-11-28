<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use RuntimeException;

/** The RADIUS exchange did not produce a trustworthy answer. The message is safe to show; it never holds the secret. */
final class RadiusFailure extends RuntimeException {
}
