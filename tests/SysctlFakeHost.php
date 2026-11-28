<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\CommandOutput;

/** A synthetic kernel for sysctl(8), ip6addrctl(8) and its rc script. Records every argument vector it is given. */
final class SysctlFakeHost {
	/** @var list<list<string>> */
	public array $calls = [];
	/** @var array<string,array{value:string,writable:bool}> */
	public array $oids = [];
	/** @var list<string> names whose writes exit non-zero */
	public array $rejectWrites = [];
	/** @var list<string> names whose writes succeed but are not kept */
	public array $ignoreWrites = [];
	public bool $preferIpv4 = false;
	public bool $rcFails = false;
	public bool $rcIgnored = false;

	public function __construct() {
		foreach (['net.inet.tcp.blackhole' => '2', 'net.inet.udp.blackhole' => '1', 'net.inet.ip.random_id' => '1', 'kern.randompid' => '347',
			'net.inet.ip.forwarding' => '1', 'net.link.ether.inet.log_arp_wrong_iface' => '1', 'net.link.ether.inet.log_arp_movements' => '1',
			'net.inet.tcp.recvspace' => '65228', 'kern.corefile' => '/root/%N.core'] as $name => $value) {
			$this->oids[$name] = ['value' => $value, 'writable' => true];
		}
		$this->oids['kern.ostype'] = ['value' => 'FreeBSD', 'writable' => false];
		$this->oids['kern.securelevel'] = ['value' => '-1', 'writable' => true];
	}

	/** @param list<string> $argv */
	public function __invoke(array $argv): CommandOutput {
		$this->calls[] = $argv;
		$program = array_shift($argv);
		return match ($program) {
			'/sbin/sysctl' => $this->sysctl($argv),
			'/usr/sbin/ip6addrctl' => new CommandOutput(0, "Prefix                          Prec Label      Use\n::1/128                           50     0        0\n"
				. "::/0                              40     1        0\n::ffff:0.0.0.0/96                 " . ($this->preferIpv4 ? '100' : '35') . "     4        0\n"),
			'/etc/rc.d/ip6addrctl' => $this->rc($argv),
			default => throw new RuntimeException('Unexpected executable ' . $program),
		};
	}

	/** @return list<string> the argument vectors that wrote a value */
	public function writes(): array {
		$writes = [];
		foreach ($this->calls as $argv) {
			if ($argv[0] === '/sbin/sysctl' && count($argv) === 2 && str_contains($argv[1], '=')) {
				$writes[] = $argv[1];
			}
		}
		return $writes;
	}

	/** @param list<string> $argv */
	private function sysctl(array $argv): CommandOutput {
		if ($argv[0] === '-n' && count($argv) === 2) {
			return isset($this->oids[$argv[1]]) ? new CommandOutput(0, $this->oids[$argv[1]]['value'] . "\n") : new CommandOutput(1, '');
		}
		if ($argv === ['-N', $argv[1] ?? '']) {
			return isset($this->oids[$argv[1]]) ? new CommandOutput(0, $argv[1] . "\n") : new CommandOutput(1, '');
		}
		if (count($argv) === 3 && $argv[0] === '-W' && $argv[1] === '-N') {
			return isset($this->oids[$argv[2]]) && $this->oids[$argv[2]]['writable'] ? new CommandOutput(0, $argv[2] . "\n") : new CommandOutput(0, '');
		}
		if (count($argv) === 1 && str_contains($argv[0], '=')) {
			[$name, $value] = explode('=', $argv[0], 2);
			if (!isset($this->oids[$name]) || !$this->oids[$name]['writable'] || in_array($name, $this->rejectWrites, true)) {
				return new CommandOutput(1, '');
			}
			if (!in_array($name, $this->ignoreWrites, true)) {
				$this->oids[$name]['value'] = $value;
			}
			return new CommandOutput(0, $name . ': ' . $value . "\n");
		}
		$lines = '';
		foreach ($argv as $name) {
			if (isset($this->oids[$name])) {
				$lines .= $name . ': ' . $this->oids[$name]['value'] . "\n";
			}
		}
		return new CommandOutput($lines === '' ? 1 : 0, $lines);
	}

	/** @param list<string> $argv */
	private function rc(array $argv): CommandOutput {
		if ($this->rcFails) {
			return new CommandOutput(1, '');
		}
		if (!$this->rcIgnored) {
			$this->preferIpv4 = $argv === ['prefer_ipv4'];
		}
		return new CommandOutput(0, '');
	}
}
