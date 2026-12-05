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
		return ['scopes' => $settings->listeners(),
			'config' => $config, 'sha256' => hash('sha256', $config)];
	}

	public function apply(ServerConfig $settings): void {
		foreach ($settings->files() as $name => $contents) {
			PrivateFile::replace($this->state->directory . '/' . $name, $contents);
		}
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
		$subnets = json_decode($confirmed['config'], true, flags: JSON_THROW_ON_ERROR)['Dhcp4']['subnet4'];
		$roles = array_column($confirmed['scopes'], 'interface', 'id');
		$subnets = array_map(static fn(array $subnet): array => $subnet + ['role' => $roles[$subnet['id']] ?? null], $subnets);
		return LeasePage::read($this->process->leasePage($after ?? 'start', $limit + 1), $subnets, $after, $limit, time(), $includeReservation);
	}

	/**
	 * The Pools and High availability parts of the lease status page. Each part is empty when its source cannot be read, so a
	 * missing high availability hook or an oversized lease table never hides the leases themselves.
	 *
	 * @return array{pools:list<array<string,mixed>>,ha:list<array<string,mixed>>}
	 */
	public function summary(): array {
		$summary = ['pools' => [], 'ha' => []];
		if (!$this->running()) return $summary;
		$receipt = $this->receipt();
		$config = json_decode($receipt['config'], true, flags: JSON_THROW_ON_ERROR)['Dhcp4'];
		$roles = array_column($receipt['scopes'], 'interface', 'id');
		$subnets = array_map(static fn(array $subnet): array => $subnet + ['role' => $roles[$subnet['id']] ?? null], $config['subnet4'] ?? []);
		try {
			$summary['pools'] = PoolUtilisation::rows($subnets, $this->process->leaseAll(), time());
		} catch (Throwable) {
		}
		foreach ($config['hooks-libraries'] ?? [] as $hook) {
			$ha = is_array($hook) && is_array($hook['parameters']['high-availability'][0] ?? null) ? $hook['parameters']['high-availability'][0] : null;
			if ($ha === null) continue;
			$names = ['local' => (string)($ha['this-server-name'] ?? '')];
			foreach ($ha['peers'] ?? [] as $peer) {
				if (is_array($peer) && ($peer['name'] ?? null) !== $names['local']) $names['remote'] = (string)($peer['name'] ?? '');
			}
			try {
				$summary['ha'] = HaStatus::nodes($this->process->status(), is_int($ha['heartbeat-delay'] ?? null) ? $ha['heartbeat-delay'] : 10000, $names);
			} catch (Throwable) {
			}
			break;
		}
		return $summary;
	}

	/** Raw leases of the verified running server; empty when stopped. */
	public function rawLeases(): array {
		return $this->running() ? $this->process->leaseAll() : [];
	}

	public function deleteLease(string $address): void {
		$this->requireRunning();
		$this->process->change(['command' => 'lease4-del', 'arguments' => ['ip-address' => $address]], 'The lease could not be deleted.');
	}

	public function clearLeases(): void {
		$this->requireRunning();
		foreach (array_column($this->receipt()['scopes'], 'id') as $id) {
			$this->process->change(['command' => 'lease4-wipe', 'arguments' => ['subnet-id' => $id]], 'The leases could not be cleared.');
		}
	}

	private function requireRunning(): void {
		if (!$this->running()) {
			throw new RuntimeException('The DHCP server is stopped.');
		}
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
			|| !is_array($data['scopes'] ?? null) || $data['scopes'] === [] || !array_is_list($data['scopes'])
			|| !array_all($data['scopes'], static fn(mixed $row): bool => is_array($row) && is_int($row['id'] ?? null)
				&& is_string($row['interface'] ?? null) && InterfaceBinding::validInternalRole($row['interface'])
				&& is_string($row['device'] ?? null) && InterfaceBinding::validDevice($row['device'])
				&& is_string($row['address'] ?? null) && TextFormat::Ipv4Unicast->accepts($row['address']))) {
			throw new RuntimeException('Invalid DHCPv4 service receipt.');
		}
		return $data;
	}
}
