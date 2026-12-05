<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceAddresses;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Ppp\PppLink;
use FreeSense\Network\Ppp\PppLinks;
use FreeSense\Network\Wireless\WirelessService;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use Throwable;

/**
 * The one owner of a change to virtual devices on a running system. A rebuilt device lost everything the kernel had on it:
 * its saved addresses go back at once (under the caller's configuration lock), and what has its own owner (virtual IPs,
 * static IPv6 and static routes, PPP links on it, services bound to it) follows in a detached process that takes the lock
 * itself (`freesense-devices follow`).
 */
final readonly class DeviceActivation {
	private const string PROGRAM = '/usr/local/sbin/freesense-devices';
	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	public function __construct(private DeviceService $devices = new DeviceService(), ?Closure $command = null,
		private ?InterfaceAddresses $addresses = null, private ?WirelessService $wireless = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/** @return array{changed: list<string>, removed: list<string>, pending: array<string,string>, failed: list<string>, notes: list<string>} */
	public function apply(DOMDocument $doc, bool $retry = true): array {
		$result = $this->devices->apply($doc, retry: $retry);
		if ($result['changed'] === []) {
			return $result + ['notes' => []];
		}
		// A rebuilt wireless clone has lost its network: SSID, channel and daemons go back before its address does.
		$notes = [...$this->configureWireless($doc, $result['changed']), ...$this->replayAddresses($doc, $result['changed'])];
		if (($this->command)(['/usr/sbin/daemon', '-f', self::PROGRAM, 'follow', ...$result['changed']])->exitCode !== 0) {
			$notes[] = 'Virtual IPs and routes of the rebuilt devices could not be restored. Apply them again.';
		}
		return $result + ['notes' => $notes];
	}

	/** @param list<string> $devices @return list<string> */
	private function configureWireless(DOMDocument $doc, array $devices): array {
		$clones = array_filter($devices, static fn(string $device): bool => array_any(DeviceCatalog::records($doc, new WirelessKind()),
			static fn(array $clone): bool => ($clone['cloneif'] ?? '') === $device));
		if ($clones === []) {
			return [];
		}
		try {
			$result = ($this->wireless ?? new WirelessService(command: $this->command))->apply($doc, array_values($clones), true);
		} catch (Throwable $failure) {
			return ['Wireless: ' . $failure->getMessage()];
		}
		return [...$result['notes'], ...array_values($result['failed'])];
	}

	/** @param list<string> $devices @return list<string> */
	private function replayAddresses(DOMDocument $doc, array $devices): array {
		$addresses = $this->addresses ?? new InterfaceAddresses(command: $this->command);
		$path = new DOMXPath($doc);
		$notes = [];
		$ipv4 = InterfaceAddresses::configured($doc);
		foreach ($path->query('/freesense/interfaces/*[enable]') as $element) {
			$role = $element->nodeName;
			$device = trim($path->evaluate('string(if)', $element));
			if (!InterfaceBinding::validRole($role) || !in_array($device, $devices, true)) {
				continue;
			}
			try {
				$row = $ipv4[$role] ?? null;
				if ($row !== null && $row['type'] === 'static') {
					[$address, $prefix] = LanAddress::parse((string)$row['cidr']);
					($this->command)(['/sbin/ifconfig', $device, 'inet', "$address/$prefix", 'up']);
					$addresses->defaultRoute($path, $role, $device);
				} elseif ($row !== null && $row['type'] === 'dhcp') {
					// A client left from the destroyed device would keep the new one without a lease.
					($this->command)(['/usr/sbin/service', 'dhclient', 'onestop', $device]);
					$addresses->linkUp($doc, $device);
				} else {
					($this->command)(['/sbin/ifconfig', $device, 'up']);
				}
				$address6 = trim($path->evaluate('string(ipaddrv6)', $element));
				$bits6 = trim($path->evaluate('string(subnetv6)', $element));
				if (filter_var($address6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && preg_match('/\A[0-9]{1,3}\z/', $bits6) === 1) {
					($this->command)(['/sbin/ifconfig', $device, 'inet6', '-ifdisabled', 'auto_linklocal']);
					($this->command)(['/sbin/ifconfig', $device, 'inet6', $address6, 'prefixlen', $bits6, 'alias']);
				}
				$notes[] = strtoupper($role) . ' reconfigured.';
			} catch (Throwable $failure) {
				$notes[] = strtoupper($role) . ': ' . $failure->getMessage();
			}
		}
		return $notes;
	}

	/**
	 * After a rebuild: virtual IPs (before the routes that may use them), then what runs as its own command.
	 * @param list<string> $devices
	 * @return list<string> what could not be restored
	 */
	public function follow(ConfigurationStore $store, array $devices, ?VirtualIpService $virtual = null): array {
		$problems = [];
		$commands = $store->withLockedDocument(function (DOMDocument $doc) use ($store, $devices, $virtual, &$problems): array {
			try {
				$static = StaticIpv6::fromDocument($doc);
				if ($static !== null && array_intersect([$static->lanDevice, $static->wanDevice], $devices) !== []) {
					(new Ipv6Runtime())->prepare($static);
				}
			} catch (Throwable $failure) {
				$problems[] = 'Static IPv6: ' . $failure->getMessage();
			}
			try {
				($virtual ?? new VirtualIpService($store))->rebuilt($doc, $devices);
			} catch (Throwable $failure) {
				$problems[] = 'Virtual IPs: ' . $failure->getMessage();
			}
			return self::followers($doc, $devices);
		});
		foreach ($commands as $argv) {
			if (($this->command)($argv)->exitCode !== 0) {
				$problems[] = basename($argv[0]) . ' ' . implode(' ', array_slice($argv, 1)) . ' failed.';
			}
		}
		return $problems;
	}

	/** @param list<string> $devices @return list<list<string>> */
	public static function followers(DOMDocument $doc, array $devices): array {
		// Rebuilding a virtual link can reset offload flags on its physical parents.
		$commands = [['/usr/local/sbin/freesense-config', 'apply-nics']];
		// A PPP link whose port was rebuilt lost its session.
		try {
			foreach (PppLink::roles($doc) as $role) {
				$link = InterfaceBinding::forRole($doc, $role)->device;
				$ports = explode(',', (string)(PppLinks::forDevice($doc, $link)['ports'] ?? ''));
				if (array_intersect($ports, $devices) !== []) {
					$commands[] = ['/usr/local/sbin/freesense-ppp', 'reset', $link];
				}
			}
		} catch (InvalidArgumentException) {
			// A PPP entry that does not read is reported by its own page.
		}
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/interfaces/*[enable][ipaddrv6="dhcp6" or ipaddrv6="slaac" or ipaddrv6="track6"]/if') as $node) {
			if (in_array(trim($node->textContent), $devices, true)) {
				$commands[] = ['/usr/local/sbin/freesense-dhcp6-client', 'apply'];
				break;
			}
		}
		$commands[] = ['/usr/local/sbin/freesense-static-routes', 'start'];
		foreach (['freesense-dhcp4', 'freesense-resolver', 'freesense-dhcp-relay', 'freesense-openvpn', 'freesense-ipsec'] as $service) {
			$commands[] = ["/usr/local/sbin/$service", 'apply'];
		}
		return $commands;
	}
}
