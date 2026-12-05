<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use Throwable;

/**
 * IPv4 addresses of the optional interfaces at boot, and the DHCP client of any assigned interface whose link comes up later
 * (1.2 configured every enabled interface at boot and again from rc.linkup). LAN boot addresses stay with LanAddress, those of
 * a WAN with a gateway with WanAddress. PPP types belong to PppLink; an interface without an IPv4 type is only brought up.
 */
final readonly class InterfaceAddresses {
	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(), ?Closure $command = null,
		private ?Dhcp4ClientConfig $clients = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/** @return array{arguments: list<string>, changed: bool} the DHCP client file of this interface */
	private function client(DOMDocument $doc, string $role, string $device, array $devices): array {
		return ($this->clients ?? Dhcp4ClientConfig::standard())->write($doc, $role, $device, (string)($devices[$device]['mac'] ?? ''));
	}

	/** @return array<string, array{device: string, type: string, cidr: ?string}> enabled interfaces by role; type is dhcp, static or none */
	public static function configured(DOMDocument $doc): array {
		$rows = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*') as $element) {
			$role = $element->tagName;
			if (!InterfaceBinding::validRole($role)) {
				continue;
			}
			try {
				$binding = InterfaceBinding::forRole($doc, $role);
				$address = $binding->field('ipaddr') ?? '';
				if ($address === 'dhcp') {
					$rows[$role] = ['device' => $binding->device, 'type' => 'dhcp', 'cidr' => null];
				} elseif ($address === '' || $address === 'none') {
					$rows[$role] = ['device' => $binding->device, 'type' => 'none', 'cidr' => null];
				} elseif (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
					$rows[$role] = ['device' => $binding->device, 'type' => 'static', 'cidr' => implode('/', $binding->configuredStaticIpv4())];
				}
			} catch (InvalidArgumentException) {
				// Disabled, ambiguous or shared assignments are not configured.
			}
		}
		return $rows;
	}

	/**
	 * Optional interfaces, and a WAN or LAN without an IPv4 type (brought up as 1.2 did; firewall rules need the link).
	 * @return list<string> one line per handled interface; a failing interface never stops the others
	 */
	public function applyOptional(DOMDocument $doc): array {
		$lines = [];
		$devices = $this->collector->collect()->devices;
		$links = new LinkApplier($this->command);
		// A WAN without `upstream4` (no gateway) belongs to no WAN owner: it is addressed here, as an optional interface is.
		$managedWan = (new DOMXPath($doc))->query('/freesense/interfaces/wan/upstream4')->length > 0;
		foreach (self::configured($doc) as $role => $row) {
			if (($role === 'lan' && $row['type'] !== 'none') || ($role === 'wan' && $row['type'] !== 'none' && ($managedWan || $row['type'] !== 'static'))) {
				continue;
			}
			array_push($lines, ...$links->apply($doc, $role, $devices));
			$label = strtoupper($role) . " ({$row['device']})";
			if (!isset($devices[$row['device']])) {
				$lines[] = "$label: the device is not present yet.";
				continue;
			}
			try {
				$observed = $devices[$row['device']]['inet'] ?? [];
				if ($row['type'] === 'dhcp') {
					$this->startClient($row['device'], $this->client($doc, $role, $row['device'], $devices)['arguments']);
					$lines[] = "$label: DHCP client running.";
				} elseif ($row['type'] === 'static') {
					[$address, $prefix] = LanAddress::parse((string)$row['cidr']);
					if (!in_array(['address' => $address, 'prefix' => (int)$prefix], $observed, true)) {
						$this->run(['/sbin/ifconfig', $row['device'], 'inet', "$address/$prefix", 'up']);
					}
					$lines[] = "$label: {$row['cidr']} applied.";
				} else {
					$this->run(['/sbin/ifconfig', $row['device'], 'up']);
					$lines[] = "$label: up.";
				}
			} catch (Throwable $failure) {
				$lines[] = "$label: " . $failure->getMessage();
			}
		}
		return $lines;
	}

	/**
	 * Interface Apply Changes: put the saved IPv4 settings of the WAN and optional interfaces into effect now. The LAN is
	 * left for the next boot, so the session applying the change keeps its connection.
	 * @return list<string> notes for the operator
	 */
	public function reconfigure(DOMDocument $doc, ?DOMXPath $path = null): array {
		$notes = [];
		$devices = $this->collector->collect()->devices;
		$owned = VirtualIpReceipt::installed()->owned($devices);
		$path ??= new DOMXPath($doc);
		foreach (self::configured($doc) as $role => $row) {
			$device = $row['device'];
			if ($role === 'lan' || !isset($devices[$device])) {
				continue;
			}
			array_push($notes, ...(new LinkApplier($this->command))->apply($doc, $role, $devices));
			$current = array_values(array_filter($devices[$device]['inet'] ?? [],
				static fn(array $entry): bool => !VirtualIpReceipt::recognizes($owned, $device, $entry)));
			$running = ($this->command)(['/usr/sbin/service', 'dhclient', 'onestatus', $device])->exitCode === 0;
			$client = $row['type'] === 'dhcp' ? $this->client($doc, $role, $device, $devices) : ['arguments' => [], 'changed' => false];
			if ($row['type'] === 'dhcp' && $running && !$client['changed']) {
				continue;
			}
			if ($row['type'] === 'static' && !$running) {
				[$address, $prefix] = LanAddress::parse((string)$row['cidr']);
				if ($current === [['address' => $address, 'prefix' => (int)$prefix]]) {
					$this->defaultRoute($path, $role, $device);
					continue;
				}
			}
			if ($row['type'] === 'none' && !$running && $current === []) {
				$this->run(['/sbin/ifconfig', $device, 'up']);
				continue;
			}
			if ($running) {
				$this->run(['/usr/sbin/service', 'dhclient', 'onestop', $device]);
			}
			foreach ($current as $entry) {
				($this->command)(['/sbin/ifconfig', $device, 'inet', $entry['address'], '-alias']);
			}
			if ($row['type'] === 'static') {
				[$address, $prefix] = LanAddress::parse((string)$row['cidr']);
				$this->run(['/sbin/ifconfig', $device, 'inet', "$address/$prefix", 'up']);
				$this->defaultRoute($path, $role, $device);
			} elseif ($row['type'] === 'dhcp') {
				if ($role === 'wan' && DhcpDefaultRoute::owns($doc, $role)) {
					// dhclient keeps an existing default route: drop the old one so the lease's gateway takes over.
					($this->command)(['/sbin/route', '-q', '-n', 'delete', '-inet', 'default']);
				}
				$this->startClient($device, $client['arguments']);
			} else {
				$this->run(['/sbin/ifconfig', $device, 'up']);
			}
			$notes[] = strtoupper($role) . ' reconfigured.';
		}
		$used = array_column(self::configured($doc), 'device');
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*[not(enable) and if]') as $element) {
			$device = trim((string)$path->evaluate('string(if)', $element));
			if ($element->tagName === 'lan' || in_array($device, $used, true) || !isset($devices[$device])) {
				continue;
			}
			// A disabled interface loses its DHCP client and addresses, as when 1.2 applied the change.
			$running = ($this->command)(['/usr/sbin/service', 'dhclient', 'onestatus', $device])->exitCode === 0;
			$current = array_filter($devices[$device]['inet'] ?? [], static fn(array $entry): bool => !VirtualIpReceipt::recognizes($owned, $device, $entry));
			if (!$running && $current === []) {
				continue;
			}
			if ($running) {
				$this->run(['/usr/sbin/service', 'dhclient', 'onestop', $device]);
			}
			foreach ($current as $entry) {
				($this->command)(['/sbin/ifconfig', $device, 'inet', $entry['address'], '-alias']);
			}
			$notes[] = strtoupper($element->tagName) . ' disabled.';
		}
		if (isset(self::configured($doc)['lan'])) {
			$lan = self::configured($doc)['lan'];
			if ($lan['type'] === 'static' && !in_array(explode('/', (string)$lan['cidr'])[0], array_column($devices[$lan['device']]['inet'] ?? [], 'address'), true)) {
				$notes[] = 'The changed LAN address takes effect after a reboot.';
			}
		}
		return $notes;
	}

	/** The static WAN gateway owns the default route unless System > Routing selects another default gateway. */
	public function defaultRoute(DOMXPath $path, string $role, string $device): void {
		if ($role !== 'wan') {
			return;
		}
		$gateway = trim((string)$path->evaluate('string(/freesense/interfaces/wan/upstream4)'));
		if (filter_var($gateway, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || DefaultGatewaySelection::owned($path->document, 4) !== null) {
			return;
		}
		if (trim((string)$path->evaluate('string(/freesense/interfaces/wan/subnet)')) === '32') {
			// A /32 WAN reaches its non-local gateway over a direct host route.
			($this->command)(['/sbin/route', '-q', '-n', 'add', '-inet', '-host', $gateway, '-iface', $device]);
		}
		if (($this->command)(['/sbin/route', '-q', '-n', 'change', '-inet', 'default', $gateway])->exitCode !== 0) {
			($this->command)(['/sbin/route', '-q', '-n', 'add', '-inet', 'default', $gateway]);
		}
	}

	/**
	 * A link came up. Base dhclient exits when it finds no link, so start the client of a DHCP interface again.
	 * @return ?string the role whose client was started, or null when nothing had to be done
	 */
	public function linkUp(DOMDocument $doc, string $device): ?string {
		foreach (self::configured($doc) as $role => $row) {
			if ($row['device'] === $device && $row['type'] === 'dhcp') {
				return $this->startClient($device, $this->client($doc, $role, $device, $this->collector->collect()->devices)['arguments']) ? $role : null;
			}
		}
		return null;
	}

	/**
	 * @param list<string> $arguments
	 * @return bool false when the client already runs
	 */
	private function startClient(string $device, array $arguments = []): bool {
		if (($this->command)(['/usr/sbin/service', 'dhclient', 'onestatus', $device])->exitCode === 0) {
			return false;
		}
		$this->run(['/usr/bin/install', '-d', '-o', 'root', '-g', 'wheel', '-m', '0755', '/var/run/dhclient']);
		$this->run(['/sbin/ifconfig', $device, 'up']);
		$this->run(['/sbin/dhclient', '-b', ...$arguments, $device]);
		return true;
	}

	private function run(array $argv): void {
		if (($this->command)($argv)->exitCode !== 0) {
			throw new \RuntimeException('FreeBSD could not apply the saved IPv4 configuration.');
		}
	}
}
