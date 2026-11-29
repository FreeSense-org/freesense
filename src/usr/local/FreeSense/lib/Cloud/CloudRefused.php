<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

/** A machine or datasource this release cannot set up. The message is shown to the operator on the console. */
final class CloudRefused extends \DomainException {}
