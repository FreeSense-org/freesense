<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use RuntimeException;

/** The 1.2 filter skips this entry, so leaving it out changes nothing. The message says why. */
final class NoEffect extends RuntimeException {}
