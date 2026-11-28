<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use DomainException;

/** The system has no boot environments (UFS), so an update needs the administrator's explicit confirmation. */
final class UfsConfirmationRequired extends DomainException {}
