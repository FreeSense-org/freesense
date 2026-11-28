<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use DOMDocument;

/**
 * The certificate authorities an authentication server may use to check its peer. The certificate manager owns the authorities;
 * this narrow view gives the server pages the choice list, the existence check and the PEM of one authority.
 */
interface CaRefids {
	/** @return array<string,string> reference => description */
	public function choices(DOMDocument $document): array;

	public function has(DOMDocument $document, string $refid): bool;

	/** The certificate of the authority as PEM text, or null when it is unknown or unreadable. */
	public function pem(DOMDocument $document, string $refid): ?string;
}
