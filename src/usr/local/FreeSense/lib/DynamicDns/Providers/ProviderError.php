<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use RuntimeException;

/** An update that could not be made. The message is safe to show: it holds no URL, token or credential. */
final class ProviderError extends RuntimeException {}
