<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use DomainException;

/** A public operator instruction for reconciling saved policy with native network state. */
final class ActivationConflict extends DomainException {}
