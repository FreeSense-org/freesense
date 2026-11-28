<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use RuntimeException;

/** A native apply step failed. The message is written for the operator and carries no system diagnostics. */
final class StepFailure extends RuntimeException {
}
