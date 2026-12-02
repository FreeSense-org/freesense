<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/** Reconcile only the dedicated Fleet kernel clone under its per-device lock. */
final readonly class OverlayDevice {
	private PrivateServiceState $state;

	public function __construct(private string $device, private SystemInfo $facts = new SystemInfo(), ?string $stateDirectory = null) {
		if (!in_array($device, [OverlayPlan::NODE, OverlayPlan::CONTROLLER], true)) throw new DomainException('Invalid Fleet device.');
		$this->state = new PrivateServiceState($stateDirectory ?? '/var/run/freesense-' . $device);
	}

	private static function run(array $arguments): string {
		$result = CommandOutput::read($arguments, 65536);
		if ($result->exitCode !== 0) throw new RuntimeException('The Fleet WireGuard operation failed.');
		return trim($result->stdout);
	}

	private function row(): ?array {
		foreach ($this->facts->interfaces() as $row) {
			if ($row['name'] === $this->device) return $row;
		}
		return null;
	}

	private function owner(): ?array {
		$row = $this->row();
		if ($row === null) return null;
		$marker = PrivateFile::read($this->state->directory . '/marker', 32);
		if ($marker === null || !preg_match('/\A[0-9a-f]{32}\z/', $marker)
			|| ($row['description'] ?? null) !== 'FreeSense Fleet ' . $marker || !preg_match('/\Awg[0-9]+\z/', $row['drivername'] ?? '')) {
			throw new DomainException('A different owner is using the Fleet interface name.');
		}
		$index = PrivateFile::read($this->state->directory . '/index', 16);
		if ($index !== null && $index !== (string)$row['index']) throw new DomainException('The Fleet interface was replaced.');
		return $row;
	}

	private function clear(string $name): void {
		$file = $this->state->directory . '/' . $name;
		if (file_exists($file) && !unlink($file)) throw new RuntimeException('Cannot retire Fleet runtime state.');
	}

	private function reserve(): void {
		if ($this->owner() === null) {
			$this->clear('index');
			$this->clear('active.json');
			$marker = bin2hex(random_bytes(16));
			PrivateFile::replace($this->state->directory . '/marker', $marker);
			self::run(['/sbin/ifconfig', 'wg', 'create', 'name', $this->device, 'description', 'FreeSense Fleet ' . $marker]);
		}
		$row = $this->owner() ?? throw new RuntimeException('Fleet interface creation failed.');
		PrivateFile::replace($this->state->directory . '/index', (string)$row['index']);
	}

	private function retire(): void {
		if ($this->owner() !== null) self::run(['/sbin/ifconfig', $this->device, 'destroy']);
		foreach (['index','marker','tunnel.conf','active.json'] as $name) $this->clear($name);
	}

	public function stop(): void {
		$this->state->exclusive($this->retire(...));
	}

	/** Reserve the interface name while down so PF can check the callback permit before activation. */
	public function prepare(): void {
		$this->state->exclusive($this->reserve(...));
	}

	/** FIB 0 host routes marked by this service are replayable; leave every foreign route in place. */
	private function reconcileRoutes(array $hosts): void {
		$present = [];
		foreach ($this->facts->routes('inet6', 0) as $row) {
			if ($row['prefix'] !== 128) continue;
			$host = $row['destination'];
			$owned = $row['interface'] === $this->device && in_array('1', $row['flags'], true) && in_array('2', $row['flags'], true);
			if ($owned && isset($present[$host])) throw new DomainException('Ambiguous Fleet overlay route.');
			if ($owned) $present[$host] = true;
			elseif (isset($hosts[$host])) throw new DomainException('A Fleet host route already belongs to another owner.');
		}
		foreach (array_keys(array_diff_key($present, $hosts)) as $host) {
			self::run(['/sbin/route','-n','delete','-inet6','-host',$host,'-interface',$this->device,'-proto1','-proto2','-fib','0']);
		}
		foreach (array_keys(array_diff_key($hosts, $present)) as $host) {
			self::run(['/sbin/route','-n','add','-inet6','-host',$host,'-interface',$this->device,'-proto1','-proto2','-fib','0']);
		}
		$found = [];
		foreach ($this->facts->routes('inet6', 0) as $row) {
			if ($row['prefix'] !== 128 || !isset($hosts[$row['destination']])) continue;
			if ($row['interface'] !== $this->device || !in_array('1', $row['flags'], true) || !in_array('2', $row['flags'], true)
				|| isset($found[$row['destination']])) throw new RuntimeException('Fleet host route failed native verification.');
			$found[$row['destination']] = true;
		}
		if (count($found) !== count($hosts)) throw new RuntimeException('Fleet host routes are incomplete.');
	}

	private function link(OverlayPlan $plan): void {
		$links = InterfaceSnapshot::fromRows($this->facts->interfaces())->devices;
		$exists = false;
		foreach ($links as $name=>$link) {
			foreach ($link['inet6'] as $ip) {
				if ($ip['address'] !== $plan->address) continue;
				if ($name !== $this->device || $ip['prefix'] !== 128) throw new DomainException('Fleet overlay address is already in use.');
				$exists = true;
			}
		}
		if (!$exists) self::run(['/sbin/ifconfig', $this->device, 'inet6', $plan->address, 'prefixlen', '128', 'alias']);
		self::run(['/sbin/ifconfig',$this->device,'mtu','1380','up']);
	}

	private function verify(OverlayPlan $plan): void {
		$row = $this->owner() ?? throw new RuntimeException('Fleet interface disappeared.');
		$link = InterfaceSnapshot::fromRows([$row])->devices[$this->device];
		if (!in_array('UP', $link['flags'], true) || !array_any($link['inet6'], static fn($ip)=>$ip['address'] === $plan->address && $ip['prefix'] === 128)
			|| self::run(['/usr/bin/wg','show',$this->device,'public-key']) !== $plan->publicKey()
			|| ($plan->port !== 0 && self::run(['/usr/bin/wg','show',$this->device,'listen-port']) !== (string)$plan->port)) {
			throw new RuntimeException('Fleet WireGuard identity or listener failed native verification.');
		}
		$expected = array_map(static fn(array $p): string => $p['host'] . '/128', $plan->peers);
		$actual = [];
		$peers = self::run(['/usr/bin/wg','show',$this->device,'allowed-ips']);
		foreach ($peers === '' ? [] : explode("\n", $peers) as $line) {
			$fields = preg_split('/\s+/', trim($line));
			if (count($fields) !== 2 || isset($actual[$fields[0]])) throw new RuntimeException('Invalid native Fleet peer set.');
			$actual[$fields[0]] = $fields[1];
		}
		ksort($actual);
		ksort($expected);
		if ($actual !== $expected) throw new RuntimeException('Fleet WireGuard peers differ from the approved membership.');
	}

	/** Remove one controller peer without starting an interface or adding routes. */
	public static function revokeControllerPeer(string $publicKey, string $host): void {
		$directory = '/var/run/freesense-' . OverlayPlan::CONTROLLER;
		if (PrivateServiceState::absent($directory)) return;
		$device = new self(OverlayPlan::CONTROLLER);
		$device->state->exclusive(static function () use ($device, $publicKey, $host): void {
			if ($device->owner() === null) return;
			$path = $device->state->directory . '/active.json';
			$json = PrivateFile::read($path, 131072);
			$receipt = $json === null ? null : json_decode($json, true, 6, JSON_THROW_ON_ERROR);
			self::run(['/usr/bin/wg','set',$device->device,'peer',$publicKey,'remove']);
			foreach ($device->facts->routes('inet6', 0) as $row) {
				if ($row['prefix'] === 128 && $row['destination'] === $host && $row['interface'] === $device->device
					&& in_array('1', $row['flags'], true) && in_array('2', $row['flags'], true)) {
					self::run(['/sbin/route','-n','delete','-inet6','-host',$host,'-interface',$device->device,'-proto1','-proto2','-fib','0']);
				}
			}
			if (isset($receipt['peers'][$publicKey])) {
				unset($receipt['peers'][$publicKey]);
				PrivateFile::replace($path, json_encode($receipt, JSON_THROW_ON_ERROR));
			}
		});
	}

	/** Caller holds the confirmed System policy and membership locks for this plan. */
	public function apply(OverlayPlan $plan): void {
		if ($plan->device !== $this->device) throw new DomainException('Wrong Fleet overlay owner.');
		$this->state->exclusive(function () use ($plan): void {
			$this->reserve();
			$previous = null;
			try {
				$receipt = PrivateFile::read($this->state->directory . '/active.json', 131072);
				if ($receipt !== null) $previous = $plan->previous(json_decode($receipt, true, 6, JSON_THROW_ON_ERROR));
				$this->activate($plan);
				PrivateFile::replace($this->state->directory . '/active.json', json_encode($plan->receipt(), JSON_THROW_ON_ERROR));
			} catch (\Throwable $error) {
				if ($previous === null) $this->retire();
				else {
					try {
						$this->activate($previous);
					} catch (\Throwable) {
						$this->retire();
					}
				}
				throw $error;
			}
		});
	}

	private function activate(OverlayPlan $plan): void {
		$path = $this->state->directory . '/tunnel.conf';
		try {
			PrivateFile::replace($path, $plan->configuration());
			self::run(['/usr/bin/wg','syncconf',$this->device,$path]);
		} finally {
			$this->clear('tunnel.conf');
		}
		$this->link($plan);
		$this->reconcileRoutes(array_fill_keys(array_column($plan->peers, 'host'), true));
		$this->verify($plan);
	}
}
