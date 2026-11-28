<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Dhcp6\Dhcp6Lease;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Routing\IpDefaultRoute;
use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/**
 * The 6rd and 6to4 IPv6 types (pinned interface_6rd_configure / interface_6to4_configure): an stf(4) tunnel over the IPv4
 * address of the interface, the border relay as IPv6 default route and gateway (WAN_6RD / WAN_6TO4), a host route to the IPv4
 * relay through the IPv4 gateway, and the `::1/64` of every tracking interface. The tunnel is named `<role>_stf` as in 1.2
 * (created as stfN, then renamed). The applied state is recorded for the gateway list
 * and for removal (`/var/db/freesense-dhcp6/tunnel-<role>.json`). Commands are fixed argument vectors.
 */
final readonly class StfTunnel {
	public const array TYPES = ['6rd', '6to4'];
	public const int MTU_OVERHEAD = 20;

	public function __construct(private Closure $command = CommandOutput::read(...), private SnapshotCollector $interfaces = new SnapshotCollector(),
		private NetworkFacts $facts = new SystemInfo(), private string $directory = Dhcp6Lease::DIRECTORY) {}

	/**
	 * The saved 6rd/6to4 interfaces: role, device, type, 6rd fields, MTU and trackers. Pure (document only).
	 * @return list<array{role:string,device:string,type:string,prefix:string,relay:string,v4plen:int,mtu:?int,trackers:list<array>}>
	 */
	public static function fromDocument(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		$result = [];
		foreach ($path->query('/freesense/interfaces/*[ipaddrv6="6rd" or ipaddrv6="6to4"]') as $element) {
			if (!$element instanceof DOMElement || !InterfaceBinding::validRole($element->tagName)
				|| $path->query('./enable', $element)->length === 0 || $path->query('./disabled', $element)->length > 0) {
				continue;
			}
			$text = static fn(string $name): string => trim($path->evaluate("string(./$name)", $element));
			$device = $text('device') !== '' ? $text('device') : $text('if');
			if (!InterfaceBinding::validDevice($device)) {
				continue;
			}
			$v4 = $text('prefix-6rd-v4plen');
			$mtu = $text('mtu');
			$result[] = ['role' => $element->tagName, 'device' => $device, 'type' => $text('ipaddrv6'), 'prefix' => $text('prefix-6rd'),
				'relay' => $text('gateway-6rd'), 'v4plen' => preg_match('/\A(?:[0-9]|[12][0-9]|3[0-2])\z/D', $v4) === 1 ? (int)$v4 : 0,
				'mtu' => preg_match('/\A[0-9]{3,5}\z/D', $mtu) === 1 ? (int)$mtu : null, 'trackers' => Dhcp6ClientSettings::trackersOf($doc, $element->tagName)];
		}
		return $result;
	}

	/** The 1.2 tunnel name of a role: `wan_stf`, `opt1_stf`, ... */
	public static function deviceFor(string $role): string {
		if (!InterfaceBinding::validRole($role)) {
			throw new \InvalidArgumentException('Invalid interface role.');
		}
		return $role . '_stf';
	}

	/** The addresses for one saved tunnel and a WAN IPv4 address. Pure. */
	public static function plan(array $tunnel, string $wanIpv4): Ipv6TunnelPrefix {
		return $tunnel['type'] === '6rd'
			? Ipv6TunnelPrefix::sixRd($tunnel['prefix'], $tunnel['v4plen'], $tunnel['relay'], $wanIpv4)
			: Ipv6TunnelPrefix::sixToFour($wanIpv4);
	}

	/** Bring every saved tunnel in line; tunnels of roles no longer 6rd/6to4 are removed. Returns per role 'up' or a reason. */
	public function apply(DOMDocument $doc, string $defaultGateway6 = ''): array {
		$wanted = [];
		$results = [];
		foreach (self::fromDocument($doc) as $tunnel) {
			$wanted[$tunnel['role']] = true;
			try {
				$this->up($tunnel, $defaultGateway6);
				$results[$tunnel['role']] = 'up';
			} catch (\InvalidArgumentException | RuntimeException $failure) {
				$this->down($tunnel['role']);
				$results[$tunnel['role']] = $failure->getMessage();
			}
		}
		foreach ($this->states() as $role => $_) {
			if (!isset($wanted[$role])) {
				$this->down($role);
			}
		}
		return $results;
	}

	private function up(array $tunnel, string $defaultGateway6): void {
		$devices = $this->interfaces->collect()->devices;
		$v4 = null;
		foreach ($devices[$tunnel['device']]['inet'] ?? [] as $entry) {
			$v4 = $entry['address'];
			break;
		}
		if ($v4 === null || ($tunnel['type'] === '6to4' && !self::publicIpv4($v4))) {
			throw new RuntimeException('The interface has no ' . ($tunnel['type'] === '6to4' ? 'public ' : '') . 'IPv4 address yet.');
		}
		$plan = self::plan($tunnel, $v4);
		$stf = self::deviceFor($tunnel['role']);
		$previous = $this->state($tunnel['role']);
		if ($previous !== null && $previous['ipv4'] === $v4 && $previous['address'] === $plan->address && isset($devices[$stf])) {
			return;
		}
		$this->down($tunnel['role']);
		$this->run(['/sbin/kldload', '-n', 'if_stf']);
		if (isset($devices[$stf])) {
			// A tunnel of this name left by an earlier run without its record.
			($this->command)(['/sbin/ifconfig', $stf, 'destroy']);
		}
		$created = ($this->command)(['/sbin/ifconfig', 'stf', 'create']);
		$unit = trim($created->stdout);
		if ($created->exitCode !== 0 || preg_match('/\Astf[0-9]{1,4}\z/D', $unit) !== 1) {
			throw new RuntimeException('The operating system refused the 6rd/6to4 tunnel configuration (stf create).');
		}
		if (($this->command)(['/sbin/ifconfig', $unit, 'name', $stf])->exitCode !== 0) {
			($this->command)(['/sbin/ifconfig', $unit, 'destroy']);
			throw new RuntimeException('The operating system refused the 6rd/6to4 tunnel configuration (rename).');
		}
		$this->run(['/sbin/ifconfig', $stf, 'link2']);
		$this->run(['/sbin/ifconfig', $stf, 'inet6', $plan->address, 'prefixlen', (string)$plan->prefixLength]);
		if ($tunnel['type'] === '6rd') {
			$this->run(['/sbin/ifconfig', $stf, 'stfv4br', $plan->relay4]);
			$this->run(['/sbin/ifconfig', $stf, 'stfv4net', $v4 . '/' . ($tunnel['v4plen'] > 0 ? $tunnel['v4plen'] : 32)]);
		}
		$parent = (int)($devices[$tunnel['device']]['mtu'] ?? 0);
		$mtu = $tunnel['mtu'] !== null && $tunnel['mtu'] >= 1300 ? $tunnel['mtu'] - self::MTU_OVERHEAD : ($parent > 1300 ? $parent - self::MTU_OVERHEAD : null);
		if ($mtu !== null) {
			$this->run(['/sbin/ifconfig', $stf, 'mtu', (string)$mtu]);
		}
		$this->run(['/sbin/ifconfig', $stf, 'up']);
		// The IPv4 relay is reached through the IPv4 gateway (1.2 route_add_or_change).
		$gateway4 = (new IpDefaultRoute($this->command, 4, $this->facts))->current();
		if ($gateway4 !== null && $gateway4['device'] === $tunnel['device']) {
			if (($this->command)(['/sbin/route', '-n', 'add', '-inet', '-host', $plan->relay4, $gateway4['gateway']])->exitCode !== 0) {
				$this->run(['/sbin/route', '-n', 'change', '-inet', '-host', $plan->relay4, $gateway4['gateway']]);
			}
		}
		$lan = [];
		foreach ($tunnel['trackers'] as $tracker) {
			if ($tracker['prefixId'] > $plan->maxPrefixId()) {
				continue;
			}
			$address = $plan->lanAddress($tracker['prefixId']);
			$this->run(['/sbin/ifconfig', $tracker['device'], 'inet6', $address, 'prefixlen', '64', 'alias']);
			$lan[] = ['device' => $tracker['device'], 'address' => $address];
		}
		$routes = $defaultGateway6 === '' ? $tunnel['role'] === 'wan'
			: $defaultGateway6 === strtoupper($tunnel['role']) . '_' . strtoupper($tunnel['type']);
		if ($routes) {
			$table = new IpDefaultRoute($this->command, 6, $this->facts);
			$exists = $table->current() !== null;
			$this->run(['/sbin/route', '-n', $exists ? 'change' : 'add', '-inet6', 'default', $plan->relay6]);
		}
		$this->save($tunnel['role'], ['role' => $tunnel['role'], 'type' => $tunnel['type'], 'device' => $stf, 'parent' => $tunnel['device'],
			'ipv4' => $v4, 'address' => $plan->address, 'prefix' => $plan->prefixLength, 'router' => $plan->relay6, 'relay4' => $plan->relay4,
			'routes' => $routes, 'lan' => $lan]);
	}

	/** Remove a tunnel this owner made: tracking addresses, the IPv6 default through it, the relay host route, the device. */
	public function down(string $role): void {
		$state = $this->state($role);
		if ($state === null) {
			return;
		}
		foreach ($state['lan'] ?? [] as $entry) {
			($this->command)(['/sbin/ifconfig', $entry['device'], 'inet6', $entry['address'], 'delete']);
		}
		if (($state['routes'] ?? false) === true) {
			($this->command)(['/sbin/route', '-n', 'delete', '-inet6', 'default', $state['router']]);
		}
		($this->command)(['/sbin/route', '-n', 'delete', '-inet', '-host', $state['relay4']]);
		($this->command)(['/sbin/ifconfig', $state['device'], 'destroy']);
		@unlink($this->file($role));
	}

	/** @return array<string,array> the recorded tunnels by role */
	public function states(): array {
		$result = [];
		foreach (glob($this->directory . '/tunnel-*.json') ?: [] as $file) {
			$role = substr(basename($file, '.json'), 7);
			$state = InterfaceBinding::validRole($role) ? $this->state($role) : null;
			if ($state !== null) {
				$result[$role] = $state;
			}
		}
		return $result;
	}

	public function state(string $role): ?array {
		$text = @file_get_contents($this->file($role), length: 16384);
		$data = $text === false ? null : json_decode($text, true);
		return is_array($data) && ($data['role'] ?? null) === $role && InterfaceBinding::validDevice((string)($data['device'] ?? ''))
			&& filter_var($data['router'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false
			&& filter_var($data['relay4'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $data : null;
	}

	private function save(string $role, array $state): void {
		if (!is_dir($this->directory) && !mkdir($this->directory, 0755, true) && !is_dir($this->directory)) {
			throw new RuntimeException('Cannot create the tunnel state directory.');
		}
		(new \FreeSense\System\AtomicTextFile())->write($this->file($role), json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n", 0644);
	}

	private function file(string $role): string {
		if (!InterfaceBinding::validRole($role)) {
			throw new \InvalidArgumentException('Invalid interface role.');
		}
		return $this->directory . '/tunnel-' . $role . '.json';
	}

	private static function publicIpv4(string $address): bool {
		return filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
	}

	private function run(array $argv): void {
		if (($this->command)($argv)->exitCode !== 0) {
			throw new RuntimeException('The operating system refused the 6rd/6to4 tunnel configuration (' . basename($argv[0]) . ').');
		}
	}
}
