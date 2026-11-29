<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/** A refusal or failure while talking to the other node. The reason is a stable code; the message is written here, never copied from the peer. */
final class HaPeerFailure extends \RuntimeException {
	public const array REFUSALS = [
		'sync_loop' => 'The other firewall is set up to synchronize to a firewall itself. Remove that setting there.',
		'sync_rejected' => 'The other firewall refused the configuration data.',
		'forbidden' => 'The user on the other firewall may not receive synchronized configuration (privilege "System - HA node sync").',
		'network_not_allowed' => 'The other firewall does not allow API access from this address (System > REST API > Settings).',
		'not_enabled' => 'The management API is switched off on the other firewall.',
		'unauthorized' => 'The other firewall did not accept the user name and password.',
		'second_factor_required' => 'The user on the other firewall uses two-factor authentication. Use a separate synchronization user without it.',
		'session_expired' => 'The session on the other firewall ended during the exchange.',
		'revision_conflict' => 'The configuration on the other firewall changed during the exchange. Try again.',
	];

	public function __construct(public readonly string $reason, string $message, public readonly string $fingerprint = '') {
		parent::__construct($message);
	}

	/** Turn a non-success answer into a failure with a fixed message. */
	public static function fromResponse(HaPeerResponse $response, string $fingerprint, string $fallback): self {
		$code = $response->json()['error']['code'] ?? null;
		$reason = is_string($code) && isset(self::REFUSALS[$code]) ? $code : $fallback;
		return new self($reason, self::REFUSALS[$reason] ?? 'The other firewall answered with an error (HTTP ' . $response->status . ').', $fingerprint);
	}
}
