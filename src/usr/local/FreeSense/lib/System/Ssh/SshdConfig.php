<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

/**
 * The FreeSense-owned sshd configuration. It names its own directives first (sshd keeps the first value it reads) and then
 * includes the system sshd_config for everything else, so the system file is never rewritten.
 */
final class SshdConfig {
	public const string FILE = '/etc/ssh/sshd_config.freesense';
	public const string SYSTEM_FILE = '/etc/ssh/sshd_config';
	public const string RC_FILE = '/etc/rc.conf.d/sshd';
	/** The `Match User` blocks of two-factor sign-in (SshTwoFactorService); absent while nobody needs them. */
	public const string TWO_FACTOR_FILE = '/etc/ssh/sshd_config.freesense_totp';

	public static function render(SshdSettings $settings): string {
		$keyOnly = $settings->authentication === SshdSettings::KEY_ONLY;
		$lines = [
			'# Managed by FreeSense (System > Advanced > Admin Access). Changes made here are overwritten.',
			'Port ' . $settings->port,
			'PermitRootLogin ' . ($keyOnly ? 'prohibit-password' : 'yes'),
			'PubkeyAuthentication yes',
			'PasswordAuthentication ' . ($keyOnly ? 'no' : 'yes'),
			'KbdInteractiveAuthentication ' . ($keyOnly ? 'no' : 'yes'),
			'AuthenticationMethods ' . match ($settings->authentication) {
				SshdSettings::KEY_ONLY => 'publickey', SshdSettings::BOTH => 'publickey,password', default => 'any',
			},
			'AllowAgentForwarding ' . ($settings->agentForwarding ? 'yes' : 'no'),
			'Include ' . self::SYSTEM_FILE,
			'Include ' . self::TWO_FACTOR_FILE,
		];
		return implode("\n", $lines) . "\n";
	}

	/** The rc.conf.d file that makes the rc script read the FreeSense configuration. */
	public static function rc(): string {
		return "# Managed by FreeSense.\nsshd_flags=\"-f " . self::FILE . "\"\n";
	}
}
