<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

/** Datasource data that cannot be applied. The message names the problem, never the content. */
final class InvalidMetadata extends \InvalidArgumentException {}
