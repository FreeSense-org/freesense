<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Reads the physical adapters from the kernel interface facts and their driver trees from the sysctl tree. */
final class NicInventory {
	/** Interface names that are never a physical adapter. */
	public const string VIRTUAL = '/^(lo|pflog|pfsync|enc|bridge|vlan|lagg|gif|gre|tun|tap|ovpn|wg|vxlan|ppp|ngeth|epair|ipsec|stf|wlan)\d/';

	private ?int $cpuCount = null;
	private ?string $vmGuest = null;

	public function __construct(private readonly string $virtual = self::VIRTUAL, private readonly SystemFacts $facts = new SystemInfo()) {}

	public static function probe(array $argv): ?CommandOutput {
		if (PHP_OS !== 'FreeBSD' || !is_executable($argv[0])) {
			return null;
		}
		return CommandOutput::read($argv);
	}

	/** @return array<string,NicAdapter> physical adapters sorted naturally by device name */
	public function adapters(): array {
		$result = [];
		foreach ($this->links() as $device => $link) {
			if (!self::physical($device, $this->virtual)) {
				continue;
			}
			$result[$device] = $this->build($link);
		}
		uksort($result, strnatcmp(...));
		return $result;
	}

	public function adapter(string $device): ?NicAdapter {
		if (!SnapshotCollector::validDevice($device)) {
			return null;
		}
		$link = $this->links()[$device] ?? null;
		return $link === null ? null : $this->build($link);
	}

	/** @return array<string,NicLink> every interface the kernel lists, in reported order; none when the kernel cannot be read */
	private function links(): array {
		try {
			$rows = $this->facts->interfaces();
		} catch (RuntimeException) {
			return [];
		}
		$links = [];
		foreach ($rows as $row) {
			if (is_array($row) && is_string($row['name'] ?? null) && SnapshotCollector::validDevice($row['name'])) {
				$links[$row['name']] = NicLink::fromFact($row);
			}
		}
		return $links;
	}

	public function cpuCount(): int {
		return $this->cpuCount ??= $this->number('hw.ncpu', 1);
	}

	public function vmGuest(): string {
		if ($this->vmGuest === null) {
			$value = trim((string)$this->facts->sysctlOrNull('kern.vm_guest'));
			$this->vmGuest = preg_match('/^[a-z0-9_-]{1,32}$/iD', $value) ? $value : 'none';
		}
		return $this->vmGuest;
	}

	/** @param string $virtual regular expression of the names that are not adapters (tests and lab rigs add their own) */
	public static function physical(string $device, string $virtual = self::VIRTUAL): bool {
		return SnapshotCollector::validDevice($device) && !str_contains($device, '.') && !preg_match($virtual, $device);
	}

	private function build(NicLink $link): NicAdapter {
		return new NicAdapter($link, $this->driverReadings($link->device), $this->cpuCount(), $this->vmGuest());
	}

	private function driverReadings(string $device): NicDriverReadings {
		$split = NicTuningDetector::split($device);
		if ($split === null) {
			return NicTuningDetector::detect($device, []);
		}
		$prefix = "dev.{$split['driver']}.{$split['unit']}";
		try {
			$tree = $this->facts->sysctlTree($prefix);
		} catch (RuntimeException) {
			$tree = [];
		}
		return NicTuningDetector::detect($device, NicTuningDetector::parseSysctl($prefix, $tree));
	}

	private function number(string $name, int $default): int {
		$value = trim((string)$this->facts->sysctlOrNull($name));
		return ctype_digit($value) && (int)$value > 0 ? (int)$value : $default;
	}
}
