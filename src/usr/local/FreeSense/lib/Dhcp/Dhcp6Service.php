<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use Throwable;

/** The confirmed Kea DHCPv6 generation beside its persistent leases; a failed apply restores the previous one. */
final readonly class Dhcp6Service {
	public Kea6Process $process;

	public function __construct(public PrivateServiceState $state, string $binary = '/usr/local/sbin/kea-dhcp6') {
		$this->process = new Kea6Process($state->directory, $binary);
	}

	public function check(Dhcp6Server $server): array {
		foreach ($server->haFiles as $name => $contents) {
			// TLS material of the high availability peers (pinned ha6_*.pem/.crt/.key), private to root beside the state.
			PrivateFile::replace($this->state->directory . '/' . basename($name), $contents);
		}
		$config = $server->render($this->state->directory);
		$file = $this->state->directory . '/candidate.json';
		PrivateFile::replace($file, $config);
		try {
			$this->process->check($file);
		} finally {
			unlink($file);
		}
		return ['config' => $config, 'sha256' => hash('sha256', $config), 'subnets' => $server->subnets];
	}

	public function apply(Dhcp6Server $server): void {
		$next = $this->check($server);
		$before = $this->receipt();
		$file = $this->state->directory . '/active.json';
		$confirmed = $this->state->directory . '/confirmed.json';
		if ($this->process->pid() !== null) {
			if ($before !== null && is_file($file) && file_get_contents($file) === $before['config']
				&& $this->process->verified($before) === $before['native'] && $before['config'] === $next['config']) {
				return;
			}
			$this->process->stop();
		}
		try {
			PrivateFile::replace($file, $next['config']);
			$next['native'] = $this->process->start($next);
			PrivateFile::replace($confirmed, json_encode($next, JSON_THROW_ON_ERROR));
		} catch (Throwable $failure) {
			try {
				$this->process->stop();
				if ($before !== null) {
					PrivateFile::replace($file, $before['config']);
					$this->process->start($before);
					PrivateFile::replace($confirmed, json_encode($before, JSON_THROW_ON_ERROR));
				} elseif (is_file($confirmed)) {
					unlink($confirmed);
				}
			} catch (Throwable $restore) {
				throw new RuntimeException('DHCPv6 apply and recovery both failed. Check the native listener.', previous: $restore);
			}
			throw new RuntimeException($before === null ? 'DHCPv6 startup failed.' : 'DHCPv6 apply failed. The confirmed service was restored.', previous: $failure);
		}
	}

	public function running(): bool {
		if ($this->process->pid() === null) {
			return false;
		}
		$receipt = $this->receipt() ?? throw new RuntimeException('The running DHCPv6 server has no confirmed receipt.');
		if ($this->process->verified($receipt) !== $receipt['native']) {
			throw new RuntimeException('Kea has a different DHCPv6 configuration. Review it before applying changes.');
		}
		return true;
	}

	public function stop(): void {
		$this->process->stop();
		$confirmed = $this->state->directory . '/confirmed.json';
		if (is_file($confirmed)) {
			unlink($confirmed);
		}
	}

	/** @return list<array<string,mixed>> raw Kea leases (IA_NA and IA_PD) of the running confirmed generation */
	public function leases(): array {
		if (!$this->running()) {
			return [];
		}
		$reply = $this->process->control(['command' => 'lease6-get-all']);
		if (!in_array($reply['result'] ?? null, [0, 3], true)) {
			throw new RuntimeException('Kea could not list the DHCPv6 leases.');
		}
		$rows = $reply['arguments']['leases'] ?? [];
		return is_array($rows) && array_is_list($rows) ? $rows : [];
	}

	public function deleteLease(string $address, string $type): void {
		if (!$this->running()) {
			throw new RuntimeException('The DHCPv6 server is stopped.');
		}
		$reply = $this->process->control(['command' => 'lease6-del', 'arguments' => ['ip-address' => $address, 'type' => $type]]);
		if (!in_array($reply['result'] ?? null, [0, 3], true)) {
			throw new RuntimeException('Kea could not delete the DHCPv6 lease.');
		}
	}

	/** @return array<int,array{role:string,device:string,subnet:string,domain:?string}> subnet facts of the confirmed generation */
	public function subnets(): array {
		return $this->receipt()['subnets'] ?? [];
	}

	public function receipt(): ?array {
		$file = $this->state->directory . '/confirmed.json';
		if (!is_file($file)) {
			return null;
		}
		$text = file_get_contents($file, length: Kea6Process::READBACK_LIMIT + 1);
		$data = is_string($text) && strlen($text) <= Kea6Process::READBACK_LIMIT ? json_decode($text, true, 32) : null;
		if (!is_array($data) || !is_string($data['config'] ?? null) || ($data['sha256'] ?? null) !== hash('sha256', $data['config'])
			|| !is_string($data['native'] ?? null) || !preg_match('/\A[0-9A-F]{64}\z/', $data['native']) || !is_array($data['subnets'] ?? null)) {
			throw new RuntimeException('Invalid DHCPv6 service receipt.');
		}
		return $data;
	}
}
