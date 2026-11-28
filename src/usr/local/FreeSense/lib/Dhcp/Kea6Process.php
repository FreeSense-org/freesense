<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/** The managed kea-dhcp6 process of one private state directory and its control socket. */
final readonly class Kea6Process {
	public const int READBACK_LIMIT = 2097152;

	public function __construct(private string $directory, private string $binary = '/usr/local/sbin/kea-dhcp6',
		private ProcessFacts $processes = new SystemInfo(), private NetworkFacts $network = new SystemInfo(), private ?string $runDirectory = null) {}

	private function command(): array {
		if (realpath($this->binary) !== $this->binary || !is_executable($this->binary)) {
			throw new RuntimeException('The FreeBSD Kea DHCPv6 package is unavailable.');
		}
		return ['/usr/bin/env', "KEA_PIDFILE_DIR=$this->directory", "KEA_LOCKFILE_DIR=$this->directory",
			"KEA_CONTROL_SOCKET_DIR=$this->directory", "KEA_DHCP_DATA_DIR=$this->directory",
			'KEA_LFC_EXECUTABLE=' . dirname($this->binary) . '/kea-lfc', $this->binary];
	}

	public function check(string $path): void {
		if (CommandOutput::read([...$this->command(), '-t', $path], 131072)->exitCode !== 0) {
			throw new RuntimeException('Native Kea rejected the DHCPv6 configuration.');
		}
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
			throw new RuntimeException('The DHCPv6 PID record is not a private regular file.');
		}
		$process = (new ProcessLookup($this->processes))->holder($file, 'Could not identify the process holding the DHCPv6 PID record.', ['comm' => 'kea-dhcp6']);
		if ($process === null) {
			return null;
		}
		if ($process['path'] !== $this->binary || $process['args'] !== [$this->binary, '-c', $this->directory . '/active.json']) {
			throw new RuntimeException('The PID record belongs to another DHCPv6 service.');
		}
		return $process['pid'];
	}

	public function stop(): void {
		if ($this->pid() === null) {
			return;
		}
		CommandOutput::read(['/bin/pkill', '-TERM', '-L', '-F', $this->pidfile(), '-x', 'kea-dhcp6'], 128);
		for ($i = 0; $i < 60; ++$i) {
			usleep(50000);
			if ($this->pid() === null) {
				return;
			}
		}
		throw new RuntimeException('Could not stop the managed DHCPv6 service.');
	}

	public function start(array $generation): string {
		$this->listeners(null);
		if (is_resource($connection = @stream_socket_client('unix://' . $this->directory . '/control.sock', $errno, $message, 0.2))) {
			fclose($connection);
			throw new RuntimeException('Another service owns the DHCPv6 control socket.');
		}
		if (CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '-p', $this->pidfile(),
			...$this->command(), '-c', $this->directory . '/active.json']), 256)->exitCode === 0) {
			for ($i = 0; $i < 60; ++$i) {
				usleep(50000);
				try {
					return $this->verified($generation);
				} catch (RuntimeException) {
					// The sockets appear after the PID record.
				}
			}
		}
		throw new RuntimeException('Kea did not confirm its DHCPv6 listeners and configuration.');
	}

	/** Confirm the owned process, its UDP 547 listener and the subnets and interfaces Kea reports for the requested generation. */
	public function verified(array $generation): string {
		$pid = $this->pid();
		if ($pid === null) {
			throw new RuntimeException('The managed DHCPv6 service is stopped.');
		}
		$this->listeners($pid);
		$reply = $this->control(['command' => 'config-get'], self::READBACK_LIMIT);
		$value = $reply['arguments']['Dhcp6'] ?? null;
		$hash = $reply['arguments']['hash'] ?? '';
		if (($reply['result'] ?? null) !== 0 || !is_array($value) || !is_string($hash) || !preg_match('/\A[0-9A-F]{64}\z/', $hash)) {
			throw new RuntimeException('Kea supplied an invalid DHCPv6 configuration readback.');
		}
		$expected = json_decode($generation['config'], true, flags: JSON_THROW_ON_ERROR)['Dhcp6'];
		$actual = array_map(static fn(array $subnet): array => [$subnet['id'] ?? null, $subnet['subnet'] ?? null, $subnet['interface'] ?? null], $value['subnet6'] ?? []);
		$wanted = array_map(static fn(array $subnet): array => [$subnet['id'], $subnet['subnet'], $subnet['interface']], $expected['subnet6']);
		$interfaces = $value['interfaces-config']['interfaces'] ?? null;
		if ($actual !== $wanted || !is_array($interfaces) || array_diff($expected['interfaces-config']['interfaces'], $interfaces) !== []) {
			throw new RuntimeException('The active Kea DHCPv6 subnets differ from the requested settings.');
		}
		return $hash;
	}

	public function control(array $command, int $limit = 4194304): array {
		$socket = @stream_socket_client('unix://' . $this->directory . '/control.sock', $errno, $error, 1);
		if ($socket === false) {
			throw new RuntimeException('The private DHCPv6 control socket is unavailable.');
		}
		try {
			stream_set_timeout($socket, 3);
			$query = json_encode($command, JSON_THROW_ON_ERROR);
			if (fwrite($socket, $query) !== strlen($query)) {
				throw new RuntimeException('Cannot query the running DHCPv6 service.');
			}
			$bytes = stream_get_contents($socket, $limit + 1);
			if (!is_string($bytes) || strlen($bytes) > $limit || stream_get_meta_data($socket)['timed_out']) {
				throw new RuntimeException('Incomplete DHCPv6 control reply.');
			}
		} finally {
			fclose($socket);
		}
		$reply = json_decode($bytes, true, 64);
		if (!is_array($reply)) {
			throw new RuntimeException('Invalid DHCPv6 control reply.');
		}
		return $reply;
	}

	private function listeners(?int $pid): void {
		$own = false;
		foreach ($this->network->sockets('inet6') as $socket) {
			if ($socket['listening'] !== true || !str_starts_with($socket['proto'], 'udp') || $socket['local']['port'] !== 547) {
				continue;
			}
			if ($pid !== null && $socket['pid'] === $pid) {
				$own = true;
			} elseif ($pid === null || $socket['pid'] !== $pid) {
				throw new RuntimeException('Another process is listening for DHCPv6 on port 547.');
			}
		}
		if ($pid !== null && !$own) {
			throw new RuntimeException('The DHCPv6 server has no UDP 547 listener.');
		}
	}
}
