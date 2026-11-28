<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** What the expiry check needs to know about one certificate. The Certificates capability supplies these. */
final readonly class CertificateExpiry {
	public function __construct(public string $name, public int $notBefore, public int $notAfter, public bool $revoked = false) {}
}
