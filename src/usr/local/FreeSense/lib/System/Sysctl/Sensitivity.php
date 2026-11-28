<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/** How carefully a kernel setting must be handled before it is saved. */
enum Sensitivity {
	case Allowed;
	case NeedsAcknowledgement;
	case Refused;
}
