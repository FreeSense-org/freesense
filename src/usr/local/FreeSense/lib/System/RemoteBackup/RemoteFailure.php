<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

use RuntimeException;

/* A storage operation failed; the message is safe to show (it never holds a credential). */
final class RemoteFailure extends RuntimeException {}
