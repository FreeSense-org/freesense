<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use InvalidArgumentException;

/** The refused fields of one OpenVPN editor save: field name => the pinned message, in the order they were found. */
final class EditorErrors extends InvalidArgumentException {
	/** @param array<string,string> $errors */
	public function __construct(public readonly array $errors) {
		parent::__construct((string)(reset($errors) ?: 'Check the highlighted fields.'));
	}
}
