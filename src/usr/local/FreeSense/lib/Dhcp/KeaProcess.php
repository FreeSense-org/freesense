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
		$this->listeners($generation['address'], null);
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
		throw new RuntimeException('Kea did not confirm its LAN listener and configuration.');
	}

	public function verified(array $generation): string {
		$pid = $this->pid();
		if ($pid === null) {
			throw new RuntimeException('The managed DHCPv4 service is stopped.');
		}
		$this->listeners($generation['address'], $pid);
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
		if ($rows === null || array_keys($devices) !== [$generation['device']]) {
			throw new RuntimeException('Kea is not exclusively attached to the selected LAN.');
		}
		$reply = $this->control(['command' => 'config-get'], ServerConfig::READBACK_LIMIT);
		$value = $reply['arguments']['Dhcp4'] ?? null;
		$hash = $reply['arguments']['hash'] ?? '';
		if (($reply['result'] ?? null) !== 0 || !is_array($value) || !is_string($hash) || !preg_match('/\A[0-9A-F]{64}\z/', $hash)) {
			throw new RuntimeException('Kea supplied an invalid configuration readback.');
		}
		$expected = json_decode($generation['config'], true, flags: JSON_THROW_ON_ERROR)['Dhcp4'];
		// Kea omits the default raw socket type. The kernel BPF check above verifies it independently.
		unset($expected['interfaces-config']['dhcp-socket-type']);
		$expected['subnet4'][0]['pools'][0]['pool'] = str_replace(' ', '', $expected['subnet4'][0]['pools'][0]['pool']);
		foreach ($expected['subnet4'][0]['option-data'] as $i => $option) {
			$actual = $value['subnet4'][0]['option-data'][$i]['data'] ?? null;
			if (is_string($actual)) {
				$value['subnet4'][0]['option-data'][$i]['data'] = str_replace(', ', ',', $actual);
			}
			$expected['subnet4'][0]['option-data'][$i]['data'] = str_replace(', ', ',', $option['data']);
		}
		// Kea orders hosts by its identifier index and renders option 61 as contiguous uppercase hex.
		$read = self::reservations($value['subnet4'][0]['reservations'] ?? []);
		$wanted = self::reservations($expected['subnet4'][0]['reservations'] ?? []);
		unset($expected['subnet4'][0]['reservations']);
		if ($read !== $wanted || !self::contains($value, $expected)) {
			throw new RuntimeException('The active Kea DHCPv4 options differ from the requested settings.');
		}
		return $hash;
	}

	public function leasePage(string $cursor, int $limit): array {
		return $this->control(['command' => 'lease4-get-page', 'arguments' => ['from' => $cursor, 'limit' => $limit]], 524288);
	}

	/** All DHCPv4 leases for lease registration (Dhcp\LeaseRegistration). */
	public function leaseAll(): array {
		$reply = $this->control(['command' => 'lease4-get-all'], 4194304);
		$rows = $reply['arguments']['leases'] ?? [];
		return in_array($reply['result'] ?? null, [0, 3], true) && is_array($rows) && array_is_list($rows) ? $rows : [];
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
			if (($row['boot-file-name'] ?? '') !== '' || ($row['server-hostname'] ?? '') !== ''
				|| ($row['next-server'] ?? '0.0.0.0') !== '0.0.0.0' || ($row['option-data'] ?? []) !== []
				|| ($row['client-classes'] ?? []) !== []) {
				throw new RuntimeException('Unexpected options in a managed DHCP reservation.');
			}
			$key = isset($row['hw-address']) ? 'mac:' . $row['hw-address'] : 'cid:' . strtoupper(str_replace(':', '', $row['client-id']));
			if (isset($result[$key])) { throw new RuntimeException('Duplicate native DHCP reservation identifier.'); }
			$result[$key] = [$row['ip-address'] ?? null, $row['hostname'] ?? ''];
		}
		ksort($result, SORT_STRING);
		return $result;
	}

	private static function contains(mixed $actual, mixed $expected): bool {
		if (!is_array($expected)) {
			return $actual === $expected;
		}
		if (!is_array($actual) || (array_is_list($expected) && (!array_is_list($actual) || count($actual) !== count($expected)))) {
			return false;
		}
		foreach ($expected as $key => $value) {
			if (!array_key_exists($key, $actual) || !self::contains($actual[$key], $value)) {
				return false;
			}
		}
		return true;
	}

	private function listeners(string $address, ?int $pid): void {
		$own = [];
		foreach ([...$this->network->sockets('inet'), ...$this->network->sockets('inet6')] as $socket) {
			if ($socket['listening'] !== true || !str_starts_with($socket['proto'], 'udp') || $socket['local']['port'] !== 67) {
				continue;
			}
			$endpoint = SocketTable::endpoint($socket['local']);
			if ($pid !== null && $socket['pid'] === $pid) {
				$own[$endpoint] = true;
			} elseif (in_array($endpoint, ["$address:67", '*:67', '0.0.0.0:67', '[::]:67'], true)) {
				throw new RuntimeException('Another process is listening for DHCP on the selected LAN.');
			}
		}
		if ($pid !== null && array_keys($own) !== ["$address:67"]) {
			throw new RuntimeException('The DHCPv4 server lacks an exclusive selected IPv4 socket.');
		}
	}
}
