<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/**
 * Pure rules about which kernel settings the Tunables page may change. Refused: settings that cannot be undone without a
 * reboot or that change what the kernel loads or trusts. Acknowledged: settings that can cut off the firewall or the
 * management connection. Everything else is allowed once the running kernel reports it as writable.
 */
final readonly class SysctlSafety {
	private const array REFUSED_NAMES = [
		'kern.securelevel' => 'The security level can only be raised until the next reboot, so it cannot be changed here.',
		'kern.module_path' => 'The kernel module search path decides which code the kernel loads and is not changed here.',
		'kern.init_path' => 'The program started as init is not changed here.',
		'kern.geom.debugflags' => 'GEOM debug flags can destroy disks and are not changed here.',
	];
	private const array REFUSED_PREFIXES = [
		'security.jail.' => 'Jail restrictions are not changed here.',
		'debug.' => 'Kernel debugging switches are not changed here.',
	];
	private const array SENSITIVE_PREFIXES = [
		'net.inet.ip.forwarding' => 'This switches IPv4 routing.',
		'net.inet6.ip6.forwarding' => 'This switches IPv6 routing.',
		'net.pf.' => 'This changes the packet filter limits.',
		'net.link.' => 'This changes how network interfaces and bridges behave.',
		'net.inet.carp.' => 'This changes high-availability behaviour.',
		'net.pfsync.' => 'This changes firewall state synchronisation.',
		'net.inet.ipsec.' => 'This changes IPsec behaviour.',
		'net.inet6.ipsec6.' => 'This changes IPsec behaviour.',
		'net.key.' => 'This changes IPsec key management.',
		'net.isr.' => 'This changes packet processing threads.',
		'kern.ipc.' => 'This changes system-wide buffer and socket limits.',
		'kern.random.' => 'This changes the random number generator.',
		'kern.corefile' => 'This decides where crash dumps are written.',
		'kern.coredump' => 'This decides whether crash dumps are written.',
		'kern.sugid_coredump' => 'This allows crash dumps of privileged programs.',
		'vm.' => 'This changes memory management.',
		'security.' => 'This changes a system security policy.',
	];
	private const array CORE_DIRECTORIES = ['/root/', '/var/crash/'];

	public function assess(TunableName $name, TunableValue $value): SafetyVerdict {
		$text = $name->value;
		if (isset(self::REFUSED_NAMES[$text])) {
			return new SafetyVerdict(Sensitivity::Refused, self::REFUSED_NAMES[$text]);
		}
		foreach (self::REFUSED_PREFIXES as $prefix => $reason) {
			if (str_starts_with($text, $prefix)) {
				return new SafetyVerdict(Sensitivity::Refused, $reason);
			}
		}
		if ($text === 'kern.corefile' && !$value->isDefault() && !$this->coreFileAllowed($value->value)) {
			return new SafetyVerdict(Sensitivity::Refused, 'Crash dumps may only be written under /root/ or /var/crash/.');
		}
		foreach (self::SENSITIVE_PREFIXES as $prefix => $reason) {
			if ($text === $prefix || (str_ends_with($prefix, '.') && str_starts_with($text, $prefix)) || (!str_ends_with($prefix, '.') && str_starts_with($text, $prefix . '.'))) {
				return new SafetyVerdict(Sensitivity::NeedsAcknowledgement, $reason . ' A wrong value can cut off the firewall or the management connection.');
			}
		}
		return new SafetyVerdict(Sensitivity::Allowed);
	}

	private function coreFileAllowed(string $path): bool {
		if (str_contains($path, '..') || str_contains($path, '//')) {
			return false;
		}
		return array_any(self::CORE_DIRECTORIES, static fn(string $directory): bool => str_starts_with($path, $directory) && strlen($path) > strlen($directory));
	}
}
