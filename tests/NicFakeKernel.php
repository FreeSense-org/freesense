<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Network\Nic\NicLink;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemFacts;

/**
 * A stand-in for ifconfig and sysctl built from recorded output (tests/fixtures/nic). It reproduces the
 * behaviour recorded on the native guest: an unsupported flag is a silent no-op, an unknown flag fails,
 * disabling TSO also disables LRO, disabling transmit checksum disables TSO.
 */
final class NicFakeKernel {
	/** @var array<string,array{mtu:int,mac:string,caps:array,on:array,media:string,status:string}> */
	public array $interfaces = [];
	/** @var array<string,string> */
	public array $sysctl = [];
	public array $writable = ['fc', 'enable_aim', 'iflib.tx_abdicate'];
	/** @var list<array> every command received, in order */
	public array $log = [];
	/** @var ?Closure(array): bool returns true to make this command fail with exit status 1 */
	public ?Closure $failWhen = null;
	/** @var list<string> flags that are accepted but never take effect, as a driver that ignores a request */
	public array $stubborn = [];
	/** @var ?Closure(array): void called after every successful state change */
	public ?Closure $afterChange = null;

	public function __construct() {
		$dir = __DIR__ . '/fixtures/nic';
		foreach (json_decode(file_get_contents($dir . '/interfaces.json'), true, 8, JSON_THROW_ON_ERROR) as $row) {
			$media = $row['media'] ?? null;
			$this->interfaces[$row['name']] = [
				'mtu' => $row['mtu'], 'mac' => $row['mac'] ?? '', 'caps' => $row['capabilities'], 'on' => $row['options'], 'flags' => $row['flags'],
				'media' => $media === null ? '' : $media['subtype'] . ($media['options'] === [] ? '' : ' <' . implode(',', $media['options']) . '>'),
				'status' => $media['status'] ?? '',
			];
		}
		foreach (explode("\n", trim(file_get_contents($dir . '/sysctl.txt'))) as $line) {
			[$oid, $value] = explode('=', $line, 2);
			$this->sysctl[$oid] = $value;
		}
	}

	public function run(): Closure {
		return fn(array $argv): ?CommandOutput => $this->handle($argv);
	}

	/** @return list<array> the commands that changed state (not the reads) */
	public function writes(): array {
		return array_values(array_filter($this->log, static fn(array $argv): bool => !in_array($argv[1] ?? '', ['-a', '-m', '-ei', '-n'], true)));
	}

	public function enabled(string $device): array {
		return $this->interfaces[$device]['on'];
	}

	private function handle(array $argv): CommandOutput {
		$this->log[] = $argv;
		if ($this->failWhen !== null && ($this->failWhen)($argv)) {
			return new CommandOutput(1, '');
		}
		return match ($argv[0]) {
			'/sbin/ifconfig' => $this->ifconfig($argv),
			'/sbin/sysctl' => $this->sysctl($argv),
			default => throw new RuntimeException('Unexpected command ' . $argv[0]),
		};
	}

	private function ifconfig(array $argv): CommandOutput {
		$device = $argv[1];
		if (!isset($this->interfaces[$device])) {
			return new CommandOutput(1, '');
		}
		$if = &$this->interfaces[$device];
		if ($argv[2] === 'mtu') {
			$if['mtu'] = (int)$argv[3];
			$this->changed($argv);
			return new CommandOutput(0, '');
		}
		$flag = ltrim($argv[2], '-');
		$enable = $argv[2][0] !== '-';
		$names = array_flip(NicLink::FLAGS);
		if (!isset($names[$flag])) {
			return new CommandOutput(1, '');
		}
		$name = $names[$flag];
		if (!in_array($name, $if['caps'], true) || in_array($flag, $this->stubborn, true)) {
			return new CommandOutput(0, '');
		}
		if ($enable) {
			$if['on'] = array_values(array_unique([...$if['on'], $name]));
		} else {
			$drop = [$name];
			if (in_array($name, ['TSO4', 'TSO6'], true)) {
				$drop[] = 'LRO';
			}
			if ($name === 'TXCSUM') {
				array_push($drop, 'TSO4');
			}
			$if['on'] = array_values(array_diff($if['on'], $drop));
		}
		$this->changed($argv);
		return new CommandOutput(0, '');
	}

	private function sysctl(array $argv): CommandOutput {
		if ($argv[1] === '-n') {
			return new CommandOutput(0, match ($argv[2]) { 'hw.ncpu' => "4\n", 'kern.vm_guest' => "vmware\n", default => '' });
		}
		[$oid, $value] = explode('=', $argv[1], 2);
		$leaf = preg_replace('/^dev\.[a-z]+\.[0-9]+\./', '', $oid);
		if (!isset($this->sysctl[$oid]) || !in_array($leaf, $this->writable, true)) {
			return new CommandOutput(1, '');
		}
		$this->sysctl[$oid] = $value;
		$this->changed($argv);
		return new CommandOutput(0, '');
	}

	private function changed(array $argv): void {
		if ($this->afterChange !== null) {
			($this->afterChange)($argv);
		}
	}

	/** The interface facts as the kernel reports them now: reads reflect every accepted change. @return list<array<string,mixed>> */
	public function interfaceRows(): array {
		$rows = [];
		foreach ($this->interfaces as $device => $if) {
			$row = ['name' => $device, 'type' => 'ethernet', 'mtu' => $if['mtu'], 'flags' => $if['flags'], 'capabilities' => $if['caps'], 'options' => $if['on'],
				'groups' => [], 'addresses' => []];
			if ($if['mac'] !== '') {
				$row['mac'] = $if['mac'];
			}
			if ($if['media'] !== '') {
				preg_match('/^(.*?)(?: <(.*)>)?$/', $if['media'], $parts);
				$row['media'] = ['status' => $if['status'], 'type' => 'Ethernet', 'subtype' => $parts[1], 'options' => ($parts[2] ?? '') === '' ? [] : explode(',', $parts[2])];
			}
			$rows[] = $row;
		}
		return $rows;
	}

	/** @return array<string,int|string> every sysctl below a prefix as the kernel holds it now, digits as integers */
	public function sysctlTree(string $prefix): array {
		$found = [];
		foreach ($this->sysctl as $oid => $value) {
			if (str_starts_with($oid, $prefix . '.')) {
				$found[$oid] = ctype_digit($value) && strlen($value) < 15 ? (int)$value : $value;
			}
		}
		return $found;
	}

	/** Kernel facts for NicInventory: this model's interfaces and live sysctl tree plus the CPU count and hypervisor of the recorded guest. */
	public function facts(int $cpus = 4, string $guest = 'vmware'): SystemFacts {
		return new NicKernelFacts($this, new FakeSystemFacts(['hw.ncpu' => $cpus, 'kern.vm_guest' => $guest]));
	}
}

/** FakeSystemFacts whose interface rows and sysctl tree follow the NicFakeKernel state. */
final class NicKernelFacts implements SystemFacts {
	public function __construct(private NicFakeKernel $kernel, private FakeSystemFacts $facts) {}

	public function sysctl(string $name): int|string|array {
		return $this->facts->sysctl($name);
	}

	public function sysctlOrNull(string $name): int|string|array|null {
		return $this->facts->sysctlOrNull($name);
	}

	public function sysctlTree(string $prefix): array {
		return $this->kernel->sysctlTree($prefix);
	}

	public function kenv(string $name): string {
		return $this->facts->kenv($name);
	}

	public function kenvOrNull(string $name): ?string {
		return $this->facts->kenvOrNull($name);
	}

	public function uptime(): array {
		return $this->facts->uptime();
	}

	public function loadAverage(): array {
		return $this->facts->loadAverage();
	}

	public function memory(): array {
		return $this->facts->memory();
	}

	public function mounts(): array {
		return $this->facts->mounts();
	}

	public function interfaces(): array {
		return $this->kernel->interfaceRows();
	}
}
