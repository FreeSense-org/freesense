<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;

/**
 * The programs that come from packages the appliance may not have installed yet (P2 in planning/base-os-packages.md),
 * the one place that says which setting needs which of them. Pages and owners ask `missing()` and show one line
 * ("Saved; needs a package that is not installed") instead of looking active; ShippedProgramsTest takes these paths as
 * its allow-list, so a path may only be absent from the appliance when the WebUI says so.
 */
final readonly class ProgramAvailability {
	/** feature => [absolute path, port origin, what the setting does without it] */
	public const array PROGRAMS = [
		'sshguard' => ['/usr/local/sbin/sshguard', 'security/sshguard', 'Login protection is saved but not enforced.'],
		'sshguard-pf' => ['/usr/local/libexec/sshg-fw-pf', 'security/sshguard', 'Login protection is saved but not enforced.'],
		'scponly' => ['/usr/local/bin/scponly', 'shells/scponly', 'The copy-files shell is saved; such users cannot log in.'],
		'scponlyc' => ['/usr/local/sbin/scponlyc', 'shells/scponly', 'The chroot copy-files shell is saved; such users cannot log in.'],
		'ssh_tunnel_shell' => ['/usr/local/sbin/ssh_tunnel_shell', 'sysutils/ssh_tunnel_shell', 'The tunnel-only shell is saved; such users cannot log in.'],
		'smartctl' => ['/usr/local/sbin/smartctl', 'sysutils/smartmontools', 'S.M.A.R.T. data cannot be read.'],
		'choparp' => ['/usr/local/sbin/choparp', 'net-mgmt/choparp', 'Proxy ARP virtual IPs are saved but not answered.'],
		'pam_ldap' => ['/usr/local/lib/pam_ldap.so', 'security/pam_ldap', 'Shell login through LDAP is not possible.'],
		'nss_ldap' => ['/usr/local/lib/nss_ldap.so.1', 'net/nss_ldap', 'Shell login through LDAP is not possible.'],
		'pam_mkhomedir' => ['/usr/local/lib/pam_mkhomedir.so', 'security/pam_mkhomedir', 'Shell login through LDAP is not possible.'],
		'pam_google_authenticator' => ['/usr/local/lib/pam_google_authenticator.so', 'security/pam_google_authenticator',
			'SSH password logins of users with two-factor authentication are refused.'],
		'microcode-intel' => ['/boot/firmware/intel-ucode.bin', 'sysutils/cpu-microcode-intel', 'Early microcode loading is saved but has no firmware file.'],
		'microcode-amd' => ['/boot/firmware/amd-ucode.bin', 'sysutils/cpu-microcode-amd', 'Early microcode loading is saved but has no firmware file.'],
	];

	public const string NOTICE = 'Saved; needs a package that is not installed';

	private Closure $exists;

	/** @param ?Closure(string): bool $exists */
	public function __construct(?Closure $exists = null, private string $root = '') {
		$this->exists = $exists ?? static fn(string $path): bool => is_file($path) && (str_ends_with($path, '.so') || str_ends_with($path, '.so.1')
			|| str_ends_with($path, '.bin') || is_executable($path));
	}

	public function installed(string $feature): bool {
		return ($this->exists)($this->root . self::entry($feature)[0]);
	}

	/**
	 * The missing ones among `$features`, each as the line a page shows. Empty when all are installed.
	 * @param list<string> $features
	 * @return list<array{feature:string,program:string,package:string,effect:string,message:string}>
	 */
	public function missing(array $features): array {
		$notices = [];
		$packages = [];
		foreach ($features as $feature) {
			if ($this->installed($feature)) continue;
			[$path, $package, $effect] = self::entry($feature);
			if (isset($packages[$package])) continue;
			$packages[$package] = true;
			$notices[] = ['feature' => $feature, 'program' => $path, 'package' => $package, 'effect' => $effect,
				'message' => self::NOTICE . ' (' . $package . '). ' . $effect];
		}
		return $notices;
	}

	/** @return array<string,string> absolute path => reason, the allow-list of ShippedProgramsTest */
	public static function allowList(): array {
		$list = [];
		foreach (self::PROGRAMS as [$path, $package, $effect]) $list[$path] = $package . ': ' . $effect;
		return $list;
	}

	/** @return array{0:string,1:string,2:string} */
	private static function entry(string $feature): array {
		return self::PROGRAMS[$feature] ?? throw new \InvalidArgumentException('Unknown program feature ' . $feature . '.');
	}
}
