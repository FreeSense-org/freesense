<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/** What the running kernel says about one setting. */
enum OidState {
	case Unknown;
	case ReadOnly;
	case Writable;
}
