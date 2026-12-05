<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Network\Diagnostics\SocketTable;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use RuntimeException;

final readonly class KeaProcess {
	public function __construct(private string $directory, private string $binary = '/usr/local/sbin/kea-dhcp4',
		private ProcessFacts $processes = new SystemInfo(), private NetworkFacts $network = new SystemInfo(), private ?string $runDirectory = null) {}

	public function check(string $path): void {
		if (CommandOutput::read([...$this->command(), '-t', $path], 131072)->exitCode !== 0) {
			throw new RuntimeException('Native Kea rejected the DHCPv4 configuration.');
		}
	}

	private function command(): array {
		if (realpath($this->binary) !== $this->binary || !is_executable($this->binary)) {
			throw new RuntimeException('The FreeBSD Kea DHCPv4 package is unavailable.');
		}
		return ['/usr/bin/env', "KEA_PIDFILE_DIR=$this->directory", "KEA_LOCKFILE_DIR=$this->directory",
			"KEA_CONTROL_SOCKET_DIR=$this->directory", "KEA_DHCP_DATA_DIR=$this->directory",
			'KEA_LFC_EXECUTABLE=' . dirname($this->binary) . '/kea-lfc', $this->binary];
	}

	/** The native process helper reads PID records under /var/run only; leases and the configuration stay in the state directory. */
	private function pidfile(): string {
		$run = $this->runDirectory ?? '/var/run/' . basename($this->directory);
		if (!is_dir($run)) {
			@mkdir($run, 0700);
		}
		return $run . '/process.pid';
	}

	public function pid(): ?int {
		$file = $this->pidfile();
		clearstatcache(true, $file);
		if (!is_file($file)) {
			return null;
		}
		$stat = lstat($file);
		if (!$stat || ($stat['mode'] & 0170022) !== 0100000 || $stat['uid'] !== 0 || $stat['nlink'] !== 1) {
			throw new RuntimeException('The DHCPv4 PID record is not a private regular file.');
		}
		$process = (new ProcessLookup($this->processes))->holder($file, 'Could not identify the process holding the DHCPv4 PID record.', ['comm' => 'kea-dhcp4']);
		if ($process === null) {
			// A crash or a completed stop can leave an unlocked or disappearing private record.
			return null;
		}
		if ($process['path'] !== $this->binary) {
			throw new RuntimeException('The PID record does not refer to the managed Kea executable.');
		}
		if ($process['args'] !== [$this->binary, '-c', $this->directory . '/active.json']) {
			throw new RuntimeException('The PID record belongs to another DHCPv4 service.');
		}
		return $process['pid'];
	}

	public function stop(): void {
		if ($this->pid() === null) {
			return;
		}
		CommandOutput::read(['/bin/pkill', '-TERM', '-L', '-F', $this->pidfile(), '-x', 'kea-dhcp4'], 128);
		for ($i = 0; $i < 60; ++$i) {
			usleep(50000);
			if ($this->pid() === null) {
				return;
			}
		}
		throw new RuntimeException('Could not stop the managed DHCPv4 service.');
	}

	public function start(array $generation): string {
		$this->listeners(array_column($generation['scopes'], 'address'), null);
		if (is_resource($connection = @stream_socket_client('unix://' . $this->directory . '/control.sock', $errno, $message, 0.2))) {
			fclose($connection);
			throw new RuntimeException('Another service owns the DHCP control socket.');
		}
		if (CommandOutput::read(\FreeSense\System\SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '-p', $this->pidfile(),
			...$this->command(), '-c', $this->directory . '/active.json']), 256)->exitCode === 0) {
			for ($i = 0; $i < 60; ++$i) {
				usleep(50000);
				try {
					return $this->verified($generation);
				} catch (RuntimeException) {
					// The socket and BPF attachment can appear after the PID record.
				}
			}
		}
		throw new RuntimeException('Kea did not confirm its listeners and configuration.');
	}

	public function verified(array $generation): string {
		$pid = $this->pid();
		if ($pid === null) {
			throw new RuntimeException('The managed DHCPv4 service is stopped.');
		}
		$this->listeners(array_column($generation['scopes'], 'address'), $pid);
		try {
			$rows = $this->network->bpf();
		} catch (RuntimeException) {
			$rows = null;
		}
		$devices = [];
		foreach ($rows ?? [] as $row) {
			if (($row['pid'] ?? null) === $pid) {
				$devices[(string)($row['interface'] ?? '')] = true;
			}
		}
		$attached = array_keys($devices);
		$wanted = array_column($generation['scopes'], 'device');
		sort($attached, SORT_STRING);
		sort($wanted, SORT_STRING);
		if ($rows === null || $attached !== $wanted) {
			throw new RuntimeException('Kea is not exclusively attached to the selected interfaces.');
		}
		$reply = $this->control(['command' => 'config-get'], ServerConfig::READBACK_LIMIT);
		$value = $reply['arguments']['Dhcp4'] ?? null;
		$hash = $reply['arguments']['hash'] ?? '';
		if (($reply['result'] ?? null) !== 0 || !is_array($value) || !is_string($hash) || !preg_match('/\A[0-9A-F]{64}\z/', $hash)) {
			throw new RuntimeException('Kea supplied an invalid configuration readback.');
		}
		$expected = json_decode($generation['config'], true, flags: JSON_THROW_ON_ERROR)['Dhcp4'];
		self::confirm($expected, $value);
		return $hash;
	}

	/**
	 * The readback must report the requested subnets with their pools, options and reservations. Kea adds defaults and orders
	 * and spells values its own way; the configuration hash in the receipt detects any later change.
	 */
	public static function confirm(array $expected, array $actual): void {
		if (!is_array($actual['subnet4'] ?? null) || count($actual['subnet4']) !== count($expected['subnet4'])) {
			throw new RuntimeException('The active Kea DHCPv4 subnets differ from the requested settings.');
		}
		foreach ($expected['subnet4'] as $at => $subnet) {
			$native = $actual['subnet4'][$at];
			if (!is_array($native) || self::identity($native) !== self::identity($subnet)) {
				throw new RuntimeException('The active Kea DHCPv4 subnets differ from the requested settings.');
			}
			// Kea orders hosts by its identifier index and renders option 61 as contiguous uppercase hex.
			if (self::reservations($native['reservations'] ?? []) !== self::reservations($subnet['reservations'] ?? [])) {
				throw new RuntimeException('The active Kea DHCPv4 reservations differ from the requested settings.');
			}
			$options = self::options($native['option-data'] ?? []);
			foreach (self::options($subnet['option-data'] ?? []) as $name => $data) {
				if (($options[$name] ?? null) !== $data) {
					throw new RuntimeException('The active Kea DHCPv4 options differ from the requested settings.');
				}
			}
		}
	}

	private static function identity(array $subnet): array {
		return [$subnet['id'] ?? null, $subnet['subnet'] ?? null, $subnet['interface'] ?? null, $subnet['valid-lifetime'] ?? null,
			array_map(static fn(mixed $pool): string => str_replace(' ', '', is_array($pool) && is_string($pool['pool'] ?? null) ? $pool['pool'] : ''),
				is_array($subnet['pools'] ?? null) ? $subnet['pools'] : [])];
	}

	/** @return array<string,string> option name => data, without the spacing Kea may change */
	private static function options(mixed $rows): array {
		$result = [];
		foreach (is_array($rows) ? $rows : [] as $row) {
			if (is_array($row) && is_string($row['name'] ?? null) && is_string($row['data'] ?? null)) {
				$result[$row['name']] = rtrim(str_replace(', ', ',', $row['data']), '.');
			}
		}
		return $result;
	}

	public function leasePage(string $cursor, int $limit): array {
		return $this->control(['command' => 'lease4-get-page', 'arguments' => ['from' => $cursor, 'limit' => $limit]], 524288);
	}

	/** The server and high availability status (`status-get`). */
	public function status(): array {
		return $this->control(['command' => 'status-get'], 65536);
	}

	/** All DHCPv4 leases for lease registration (Dhcp\LeaseRegistration). */
	public function leaseAll(): array {
		$reply = $this->control(['command' => 'lease4-get-all'], 4194304);
		$rows = $reply['arguments']['leases'] ?? [];
		return in_array($reply['result'] ?? null, [0, 3], true) && is_array($rows) && array_is_list($rows) ? $rows : [];
	}

	/** A change command: Kea reports 0, or 3 when there was nothing to change. */
	public function change(array $command, string $failure): void {
		if (!in_array($this->control($command, 4096)['result'] ?? null, [0, 3], true)) {
			throw new RuntimeException($failure);
		}
	}

	private function control(array $command, int $limit): array {
		$socket = @stream_socket_client('unix://' . $this->directory . '/control.sock', $errno, $error, 1);
		if ($socket === false) {
			throw new RuntimeException('The private DHCPv4 control socket is unavailable.');
		}
		try {
			stream_set_timeout($socket, 2);
			$query = json_encode($command, JSON_THROW_ON_ERROR);
			if (fwrite($socket, $query) !== strlen($query)) {
				throw new RuntimeException('Cannot query the running DHCPv4 configuration.');
			}
			$bytes = stream_get_contents($socket, $limit + 1);
			if (!is_string($bytes) || strlen($bytes) > $limit || stream_get_meta_data($socket)['timed_out']) {
				throw new RuntimeException('Incomplete DHCPv4 control readback.');
			}
		} finally {
			fclose($socket);
		}
		$reply = json_decode($bytes, true, 32);
		if (!is_array($reply)) throw new RuntimeException('Invalid DHCPv4 control reply.');
		return $reply;
	}

	private static function reservations(mixed $rows): array {
		if (!is_array($rows) || !array_is_list($rows) || count($rows) > StaticMapping::MAX_ROWS) {
			throw new RuntimeException('Unexpected native DHCP reservation list.');
		}
		$result = [];
		foreach ($rows as $row) {
			if (!is_array($row) || isset($row['hw-address']) === isset($row['client-id'])) {
				throw new RuntimeException('Invalid native DHCP reservation identifier.');
			}
			$key = isset($row['hw-address']) ? 'mac:' . $row['hw-address'] : 'cid:' . strtoupper(str_replace(':', '', $row['client-id']));
			if (isset($result[$key])) { throw new RuntimeException('Duplicate native DHCP reservation identifier.'); }
			$result[$key] = [$row['ip-address'] ?? null, $row['hostname'] ?? ''];
		}
		ksort($result, SORT_STRING);
		return $result;
	}

	/** @param list<string> $addresses one DHCP socket each, with no other process on them or on a wildcard */
	private function listeners(array $addresses, ?int $pid): void {
		$wanted = array_map(static fn(string $address): string => "$address:67", $addresses);
		$taken = [...$wanted, '*:67', '0.0.0.0:67', '[::]:67'];
		$own = [];
		foreach ([...$this->network->sockets('inet'), ...$this->network->sockets('inet6')] as $socket) {
			if ($socket['listening'] !== true || !str_starts_with($socket['proto'], 'udp') || $socket['local']['port'] !== 67) {
				continue;
			}
			$endpoint = SocketTable::endpoint($socket['local']);
			if ($pid !== null && $socket['pid'] === $pid) {
				$own[$endpoint] = true;
			} elseif (in_array($endpoint, $taken, true)) {
				throw new RuntimeException('Another process is listening for DHCP on a selected interface.');
			}
		}
		$own = array_keys($own);
		sort($own, SORT_STRING);
		sort($wanted, SORT_STRING);
		if ($pid !== null && $own !== $wanted) {
			throw new RuntimeException('The DHCPv4 server lacks an exclusive IPv4 socket on a selected interface.');
		}
	}
}
