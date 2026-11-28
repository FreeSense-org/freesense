<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\TextFormat;
use RuntimeException;
use Throwable;

/* Keep the last native-confirmed configuration beside persistent leases across restarts. */
final readonly class ServerService {
	private KeaProcess $process;

	public function __construct(public PrivateServiceState $state, string $binary = '/usr/local/sbin/kea-dhcp4') {
		$this->process = new KeaProcess($state->directory, $binary);
	}

	public function check(ServerConfig $settings): array {
		$config = $settings->render($this->state->directory . '/leases.csv');
		$file = $this->state->directory . '/candidate.json';
		PrivateFile::replace($file, $config);
		try {
			$this->process->check($file);
		} finally {
			unlink($file);
		}
		return ['device' => $settings->device, 'address' => $settings->address,
			'config' => $config, 'sha256' => hash('sha256', $config)];
	}

	public function apply(ServerConfig $settings): void {
		$next = $this->check($settings);
		$before = $this->receipt();
		$file = $this->state->directory . '/active.json';
		$confirmed = $this->state->directory . '/confirmed.json';
		if ($this->process->pid() !== null) {
			if ($before !== null && is_file($file) && file_get_contents($file) === $before['config']) {
				$this->verifyReceipt($before);
				if ($before['config'] === $next['config']) {
					return;
				}
			}
			// An interrupted apply can leave a proven owned process without its receipt.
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
					if ($this->process->start($before) !== $before['native']) {
						$this->process->stop();
						throw new RuntimeException('The prior DHCPv4 generation did not match its receipt.');
					}
					PrivateFile::replace($confirmed, json_encode($before, JSON_THROW_ON_ERROR));
				} elseif (is_file($confirmed)) {
					unlink($confirmed);
				}
			} catch (Throwable $restore) {
				throw new RuntimeException('DHCPv4 apply and recovery both failed. Check the native listener.', previous: $restore);
			}
			throw new RuntimeException($before === null ? 'DHCPv4 startup failed.' : 'DHCPv4 apply failed. The confirmed service was restored.', previous: $failure);
		}
	}

	public function running(): bool {
		if ($this->process->pid() === null) {
			return false;
		}
		$receipt = $this->receipt();
		if ($receipt === null) {
			throw new RuntimeException('The running DHCPv4 server has no confirmed receipt.');
		}
		$this->verifyReceipt($receipt);
		return true;
	}

	private function verifyReceipt(array $receipt): void {
		if ($this->process->verified($receipt) !== $receipt['native']) {
			throw new RuntimeException('Kea has a different native configuration. Review it before applying changes.');
		}
	}

	public function leases(?string $after, int $limit, bool $includeReservation = false): array {
		if (!$this->running()) {
			return ['state'=>'stopped', 'leases'=>[], 'next'=>null];
		}
		$confirmed = $this->receipt();
		$config = json_decode($confirmed['config'], true, flags: JSON_THROW_ON_ERROR)['Dhcp4']['subnet4'][0];
		return LeasePage::read($this->process->leasePage($after ?? 'start', $limit + 1), $config, $after, $limit, time(), $includeReservation);
	}

	/** Raw leases of the verified running server; empty when stopped. */
	public function rawLeases(): array {
		return $this->running() ? $this->process->leaseAll() : [];
	}

	public function stop(): void {
		$this->process->stop();
	}

	private function receipt(): ?array {
		$file = $this->state->directory . '/confirmed.json';
		if (!is_file($file)) {
			return null;
		}
		$text = file_get_contents($file, length: ServerConfig::READBACK_LIMIT + 1);
		$data = is_string($text) && strlen($text) <= ServerConfig::READBACK_LIMIT ? json_decode($text, true, 16) : null;
		if (!is_array($data) || !is_string($data['config'] ?? null) || ($data['sha256'] ?? null) !== hash('sha256', $data['config'])
			|| !is_string($data['native'] ?? null) || !preg_match('/\A[0-9A-F]{64}\z/', $data['native'])
			|| !is_string($data['device'] ?? null) || !InterfaceBinding::validDevice($data['device'])
			|| !is_string($data['address'] ?? null) || !TextFormat::Ipv4Unicast->accepts($data['address'])) {
			throw new RuntimeException('Invalid DHCPv4 service receipt.');
		}
		return $data;
	}
}
