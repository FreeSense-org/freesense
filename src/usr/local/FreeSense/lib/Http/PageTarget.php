<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

/* What a request path addresses on a catalogue page. */
enum PageTarget {
	case Shell;
	case Data;
	case Editor;
	case Asset;
}
