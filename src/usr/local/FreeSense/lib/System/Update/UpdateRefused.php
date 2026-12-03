<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use DomainException;

/**
 * An update that must not go ahead, with an operator-facing sentence and a short machine code: network, trust, signature,
 * schema, role, sequence, expired, manifest, minimum, abi, zfs, state, install. The message carries no secret and no remote text.
 */
final class UpdateRefused extends DomainException {
	public const string NETWORK = 'network';
	public const string TRUST = 'trust';
	public const string SIGNATURE = 'signature';
	public const string SCHEMA = 'schema';
	public const string ROLE = 'role';
	public const string SEQUENCE = 'sequence';
	public const string EXPIRED = 'expired';
	public const string MANIFEST = 'manifest';
	public const string MINIMUM = 'minimum';
	public const string ABI = 'abi';
	public const string ZFS = 'zfs';
	public const string STATE = 'state';
	public const string INSTALL = 'install';

	public function __construct(string $message, public readonly string $reason) {
		parent::__construct($message);
	}
}
