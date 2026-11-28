<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

/** Why the WebUI listener is, or is not, wanted. Only Active and Pending have all prerequisites. */
enum WebUiState: string {
	/** Enabled by the administrator or by the default adoption, with every prerequisite present. */
	case Active = 'active';
	/** Prerequisites hold and nothing was chosen yet: the next service start adopts the default. */
	case Pending = 'pending';
	case Disabled = 'disabled';
	case NoPassword = 'no-password';
	case LanUnassigned = 'lan-unassigned';
}
