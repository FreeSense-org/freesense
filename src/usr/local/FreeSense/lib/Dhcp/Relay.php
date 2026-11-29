<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/**
 * One supervised isc-dhcp44-relay dhcrelay per address family, replacing pinned services_dhcrelay_configure() and
 * services_dhcrelay6_configure(). dhcrelay runs in the foreground (-d) under daemon(8); the confirmed argument vector is kept so
 * only the owned process is ever signalled.
 */
final readonly class Relay {
	public const string BINARY = '/usr/local/sbin/dhcrelay';

	public function __construct(private PrivateServiceState $state, private int $family, private string $binary = self::BINARY,
		private NetworkFacts $network = new SystemInfo()) {}

	/**
	 * The pinned argument vector. DHCPv4: downstream (-id), upstream (-iu) and dual-role (-i) interfaces, then the servers;
	 * DHCPv6: -l for each downstream and -u server%interface for each upstream.
	 * @param list<string> $downstream devices of the selected interfaces that have an address of the family
	 * @param array<string,?string> $servers server address => interface towards it (null: unknown, as guess_interface_from_ip())
	 * @return list<string>
	 */
	public static function arguments(int $family, array $downstream, array $servers, bool $agent, string $pidfile): array {
		$downstream = array_values(array_unique($downstream));
		$upstream = array_values(array_unique(array_filter($servers, static fn(?string $device): bool => $device !== null)));
		if ($family === 6) {
			$up = [];
			foreach ($servers as $server => $device) {
				if ($device !== null) {
					$up[] = "$server%$device";
				}
			}
			if ($downstream === [] || $up === []) {
				throw new RuntimeException('No suitable interface found for running dhcrelay -6.');
			}
			$argv = ['-6', '-d', '-pf', $pidfile];
			foreach ($downstream as $device) {
				array_push($argv, '-l', $device);
			}
			foreach ($up as $value) {
				array_push($argv, '-u', $value);
			}
			return $argv;
		}
		$both = array_values(array_intersect($downstream, $upstream));
		$down = array_values(array_diff($downstream, $upstream, $both));
		$up = array_values(array_diff($upstream, $both));
		if ($down === [] && $both === []) {
			throw new RuntimeException('No suitable downstream interfaces found for running dhcrelay.');
		}
		if ($up === [] && $both === []) {
			throw new RuntimeException('No suitable upstream interfaces found for running dhcrelay.');
		}
		$argv = ['-d', '-pf', $pidfile];
		foreach ($down as $device) {
			array_push($argv, '-id', $device);
		}
		foreach ($up as $device) {
			array_push($argv, '-iu', $device);
		}
		foreach ($both as $device) {
			array_push($argv, '-i', $device);
		}
		if ($agent) {
			array_push($argv, '-a', '-m', 'replace');
		}
		return [...$argv, ...array_keys($servers)];
	}

	/** The argument vector for the saved settings and the live interfaces; null when the relay is disabled. */
	public function plan(DOMDocument $doc, InterfaceSnapshot $snapshot): ?array {
		$settings = RelaySettings::read($doc, $this->family);
		if (!$settings['enabled'] || $settings['interfaces'] === [] || ServerRelayExclusion::serverEnabled($doc, $this->family)
			// "CARP Status VIP": the relay runs while this node is the master of that address.
			|| ($settings['carpStatusVip'] !== 'none' && (new \FreeSense\Network\VirtualIp\CarpStatus())->standby($doc, $settings['carpStatusVip']))) {
			return null;
		}
		$bindings = InterfaceBinding::selectableBindings($doc);
		$downstream = [];
		foreach ($settings['interfaces'] as $role) {
			$device = isset($bindings[$role]) ? $bindings[$role]->device : null;
			if ($device !== null && self::addresses($snapshot, $device, $this->family) !== []) {
				$downstream[] = $device;
			}
		}
		$servers = [];
		foreach ($settings['servers'] as $server) {
			$servers[$server] = $this->towards($snapshot, $server);
		}
		return self::arguments($this->family, $downstream, $servers, $settings['agentOption'], $this->state->directory . '/dhcrelay.pid');
	}

	/** @return list<array{address:string,prefix:int}> routed addresses of a device in one family */
	private static function addresses(InterfaceSnapshot $snapshot, string $device, int $family): array {
		$result = [];
		foreach ($snapshot->devices[$device][$family === 6 ? 'inet6' : 'inet'] ?? [] as $entry) {
			$ip = IpLiteral::parse((string)($entry['address'] ?? ''));
			if ($ip !== null && ($family === 4 || $ip->isRoutedIpv6()) && ($entry['flags'] ?? []) === []) {
				$result[] = ['address' => $ip->selector(), 'prefix' => (int)$entry['prefix']];
			}
		}
		return $result;
	}

	/** The interface whose connected network holds the server, else the kernel route towards it. */
	private function towards(InterfaceSnapshot $snapshot, string $server): ?string {
		$target = IpLiteral::parse($server);
		foreach ($snapshot->devices as $device => $facts) {
			if (!InterfaceBinding::validDevice((string)$device)) {
				continue;
			}
			foreach (self::addresses($snapshot, (string)$device, $this->family) as $entry) {
				if (IpLiteral::parse($entry['address'] . '/' . $entry['prefix'])?->overlaps($target)) {
					return (string)$device;
				}
			}
		}
		$output = CommandOutput::read(['/sbin/route', '-n', 'get', ...($this->family === 6 ? ['-inet6'] : []), $server], 4096);
		if ($output->exitCode === 0 && preg_match('/^\s*interface: ([a-z][a-z0-9_]*)$/m', $output->stdout, $match) && InterfaceBinding::validDevice($match[1])) {
			return $match[1];
		}
		return null;
	}

	private function daemon(array $arguments): SupervisedDaemon {
		return new SupervisedDaemon($this->state, $this->binary, $arguments);
	}

	public function receipt(): ?array {
		$file = $this->state->directory . '/confirmed.json';
		if (!is_file($file)) {
			return null;
		}
		$data = json_decode((string)file_get_contents($file, length: 65536), true, 4);
		if (!is_array($data) || !array_is_list($data) || array_filter($data, 'is_string') !== $data) {
			throw new RuntimeException('Invalid DHCP relay receipt.');
		}
		return $data;
	}

	public function running(): bool {
		$receipt = $this->receipt();
		return $receipt !== null && $this->daemon($receipt)->pid() !== null;
	}

	public function apply(?array $arguments): void {
		$before = $this->receipt();
		if ($before !== null && $before === $arguments && $this->daemon($before)->pid() !== null) {
			return;
		}
		$this->stop();
		if ($arguments === null) {
			return;
		}
		try {
			$this->daemon($arguments)->start(fn(int $pid): bool => $this->listening($pid));
			PrivateFile::replace($this->state->directory . '/confirmed.json', json_encode($arguments, JSON_THROW_ON_ERROR));
		} catch (Throwable $error) {
			try {
				$this->daemon($arguments)->stop();
			} catch (Throwable) {
				// The failed child is gone or was never started.
			}
			throw new RuntimeException(($this->family === 6 ? 'DHCPv6' : 'DHCP') . ' relay did not start. Check the interfaces and upstream servers.', previous: $error);
		}
	}

	public function stop(): void {
		$receipt = $this->receipt();
		if ($receipt !== null) {
			$this->daemon($receipt)->stop();
			unlink($this->state->directory . '/confirmed.json');
		}
	}

	/** DHCPv4 dhcrelay is ready once it has attached BPF to its interfaces; DHCPv6 dhcrelay once it holds UDP 547. */
	private function listening(int $pid): bool {
		if ($this->family === 4) {
			foreach ($this->network->bpf() as $row) {
				if (($row['pid'] ?? null) === $pid) {
					return true;
				}
			}
			return false;
		}
		foreach ($this->network->sockets('inet6') as $socket) {
			if ($socket['pid'] === $pid && str_starts_with($socket['proto'], 'udp') && $socket['local']['port'] === 547) {
				return true;
			}
		}
		return false;
	}
}
