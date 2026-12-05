<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use Closure;
use DOMDocument;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/**
 * Release and Renew of the DHCPv4 client of one interface (the Status > Interfaces buttons of 1.2). Renew restarts the client
 * with the saved client settings, so it asks the server again for the lease it holds. Release stops the client and takes the
 * leased addresses off the interface until the next Renew. The caller holds the configuration lock.
 */
final readonly class Dhcp4ClientControl {
	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(), private Closure $command = CommandOutput::read(...),
		private ?Dhcp4ClientConfig $config = null, private string $leases = '/var/db') {}

	/** The device of an enabled interface that uses DHCP, else an InvalidArgumentException. */
	public static function device(DOMDocument $doc, string $role): string {
		$bindings = InterfaceBinding::selectableBindings($doc);
		if (!isset($bindings[$role]) || trim($bindings[$role]->field('ipaddr') ?? '') !== 'dhcp') {
			throw new InvalidArgumentException('This interface does not use DHCP.');
		}
		return $bindings[$role]->device;
	}

	public function renew(DOMDocument $doc, string $role): string {
		$device = self::device($doc, $role);
		$mac = (string)($this->collector->collect($device)->devices[$device]['mac'] ?? '');
		$arguments = ($this->config ?? Dhcp4ClientConfig::standard())->write($doc, $role, $device, $mac)['arguments'];
		$this->stop($device);
		$this->run(['/usr/bin/install', '-d', '-o', 'root', '-g', 'wheel', '-m', '0755', '/var/run/dhclient']);
		$this->run(['/sbin/ifconfig', $device, 'up']);
		$this->run(['/sbin/dhclient', '-b', ...$arguments, $device]);
		return 'Asked the DHCP server again for the lease of ' . strtoupper($role) . '.';
	}

	public function release(DOMDocument $doc, string $role): string {
		$device = self::device($doc, $role);
		$addresses = $this->collector->collect($device)->devices[$device]['inet'] ?? [];
		$lease = $addresses === [] ? null : WanLease::assignedAddress($device, $this->leases);
		if ($addresses !== [] && $lease === null) throw new RuntimeException('The DHCP client could not do this now.');
		$this->stop($device);
		foreach ($this->collector->collect($device)->devices[$device]['inet'] ?? [] as $entry) {
			if ($entry['address'] !== $lease) continue;
			$this->run(['/sbin/ifconfig', $device, 'inet', $entry['address'], '-alias']);
		}
		return 'Released the DHCP lease of ' . strtoupper($role) . '. Use Renew to ask again.';
	}

	/** Reconfigure the natural IPv4 uplink if it is running, leaving a manually released interface stopped. */
	public function followDefaultGateway(DOMDocument $doc): void {
		$role = DhcpDefaultRoute::natural($doc);
		if ($role === null) return;
		$binding = InterfaceBinding::forRole($doc, $role);
		if ($binding->field('ipaddr') !== 'dhcp') return;
		if (($this->command)(['/usr/sbin/service', 'dhclient', 'onestatus', $binding->device])->exitCode === 0) {
			$this->renew($doc, $role);
		}
	}

	public function relinquish(DOMDocument $doc, string $role): string {
		$device = self::device($doc, $role);
		if (($this->command)(['/sbin/dhclient', '-r', $device])->exitCode !== 0) {
			throw new RuntimeException('FreeBSD could not run the DHCP client.');
		}
		$this->release($doc, $role);
		$file = $this->leases . '/dhclient.leases.' . $device;
		if (is_file($file) && !@unlink($file)) {
			throw new RuntimeException('The stored lease could not be removed.');
		}
		return 'Relinquished the DHCP lease of ' . strtoupper($role) . '. The old address is not asked for again.';
	}

	private function stop(string $device): void {
		if (($this->command)(['/usr/sbin/service', 'dhclient', 'onestatus', $device])->exitCode === 0) {
			$this->run(['/usr/sbin/service', 'dhclient', 'onestop', $device]);
		}
	}

	private function run(array $argv): void {
		if (($this->command)($argv)->exitCode !== 0) {
			throw new RuntimeException('FreeBSD could not change the DHCP client.');
		}
	}
}
