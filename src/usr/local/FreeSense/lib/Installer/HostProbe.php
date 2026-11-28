<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;

/* The real machine: FreeBSD kernel facts, diskinfo and mount. */
final class HostProbe implements SystemProbe {
	/** @param ?\Closure(list<string>): string $read runs a command and returns its output; tests supply canned text */
	public function __construct(private readonly ?\Closure $read = null, private readonly SystemFacts $facts = new SystemInfo()) {}

	public function disks(): array {
		$busy = $this->busyDisks();
		$disks = [];
		foreach (preg_split('/\s+/', trim((string)$this->facts->sysctlOrNull('kern.disks'))) ?: [] as $name) {
			if (preg_match('/\A(?:da|ada|nvd|nda|vtbd|mmcsd)[0-9]{1,3}\z/D', $name) !== 1 || isset($busy[$name])) {
				continue;
			}
			$bytes = $this->bytes($name);
			if ($bytes > 0) {
				$disks[$name] = ['bytes' => $bytes, 'model' => $this->model($name)];
			}
		}
		return $disks;
	}

	public function nics(): array {
		$nics = [];
		foreach ($this->interfaceNames() as $name) {
			if (preg_match('/\A(?:lo|pflog|pfsync|enc|gif|gre|lagg|bridge|vlan|wg|tun|tap|epair|vxlan|ovpn)[0-9]*\z/D', $name) !== 1
				&& preg_match('/\A[a-z]{2,8}[0-9]{1,3}\z/D', $name) === 1) {
				$nics[] = $name;
			}
		}
		return $nics;
	}

	/** @return list<string> every interface the kernel lists */
	private function interfaceNames(): array {
		try {
			return array_values(array_filter(array_column($this->facts->interfaces(), 'name'), is_string(...)));
		} catch (\RuntimeException) {
			return [];
		}
	}

	public function firmware(): string {
		return strtolower(trim((string)$this->facts->sysctlOrNull('machdep.bootmethod'))) === 'uefi' ? 'uefi' : 'bios';
	}

	/** @return array<string, true> disks that carry a mounted file system, including the installer medium */
	private function busyDisks(): array {
		$mounted = [];
		foreach (explode("\n", $this->run(['/sbin/mount', '-p'])) as $line) {
			if (preg_match('#\A/dev/(\S+)#', $line, $m) === 1) {
				$mounted[$m[1]] = true;
			}
		}
		// A label such as gpt/rootfs names a partition: geom label status maps it to its provider.
		$labels = [];
		foreach (explode("\n", $this->run(['/sbin/geom', 'label', 'status', '-s'])) as $line) {
			$fields = preg_split('/\s+/', trim($line));
			if (isset($fields[2])) {
				$labels[$fields[0]] = $fields[2];
			}
		}
		$busy = [];
		foreach (array_keys($mounted) as $device) {
			$provider = $labels[$device] ?? $device;
			if (preg_match('/\A(?:da|ada|nvd|nda|vtbd|mmcsd|cd)[0-9]{1,3}/', $provider) === 1) {
				$busy[$this->disk($provider)] = true;
			}
		}
		return $busy;
	}

	private function disk(string $provider): string {
		return preg_replace('/(?:p[0-9]+|s[0-9]+[a-z]?)\z/', '', $provider) ?? $provider;
	}

	/** diskinfo -v prints one value per line followed by a comment: the media size is the line commented "mediasize in bytes". */
	private function bytes(string $name): int {
		foreach (explode("
", $this->run(['/usr/sbin/diskinfo', '-v', $name])) as $line) {
			if (preg_match('/\A\s*([0-9]+)\s*(?:#\s*mediasize in bytes)/', $line, $m) === 1) {
				return (int)$m[1];
			}
		}
		return 0;
	}

	private function model(string $name): string {
		foreach (explode("\n", $this->run(['/usr/sbin/diskinfo', '-v', $name])) as $line) {
			if (preg_match('/\A\s*(.+?)\s+# Disk descr\./', $line, $m) === 1) {
				return substr(preg_replace('/[^A-Za-z0-9 ._-]/', '', $m[1]) ?? '', 0, 40);
			}
		}
		return '';
	}

	/** @param list<string> $argv */
	private function run(array $argv): string {
		if ($this->read !== null) {
			return ($this->read)($argv);
		}
		return CommandOutput::read($argv, 1 << 16)->stdout;
	}
}
