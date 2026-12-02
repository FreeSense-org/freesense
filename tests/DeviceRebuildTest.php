<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* What a running system keeps when devices change: no needless rebuild, no destroyed device, addresses and followers back. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Devices\DeviceActivation;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\DeviceCommand;
use FreeSense\Network\Devices\DeviceService;
use FreeSense\Network\Devices\VxlanKind;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function rebuildCheck(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}

/** Devices with an MTU, up or down and addresses; destroying one loses them, as on FreeBSD. */
final class RebuildKernel {
	public array $devices = [];
	public array $ran = [];
	public string $refuse = '';
	private int $serial = 0;

	public function __construct() {
		foreach (['em0' => 1500, 'em1' => 9000, 'em2' => 1500] as $name => $mtu) $this->add($name, $mtu);
	}

	public function add(string $name, int $mtu = 1500): void {
		$this->devices[$name] = ['mtu' => $mtu, 'up' => false, 'mac' => sprintf('52:54:00:00:00:%02x', ++$this->serial), 'inet' => []];
	}

	public function run(array $argv): CommandOutput {
		$line = implode(' ', array_slice($argv, 1));
		$this->ran[] = basename($argv[0]) . ' ' . $line;
		if ($this->refuse !== '' && str_contains($line, $this->refuse)) return new CommandOutput(1, '');
		if (basename($argv[0]) !== 'ifconfig') return new CommandOutput(0, '');
		[$name, $verb] = [$argv[1], $argv[2] ?? ''];
		if ($verb === 'destroy') {
			if (!isset($this->devices[$name])) return new CommandOutput(1, '');
			unset($this->devices[$name]);
		} elseif (preg_match('/ name (\S+)\z/', $line, $match) === 1) {
			$this->add($match[1]);
		} elseif ($verb === 'create') {
			$this->add($name);
		} elseif ($verb === 'mtu') {
			$this->devices[$name]['mtu'] = (int)$argv[3];
		} elseif ($verb === 'up' || $verb === 'down') {
			$this->devices[$name]['up'] = $verb === 'up';
		} elseif ($verb === 'inet') {
			[$address, $bits] = array_pad(explode('/', $argv[3]), 2, '32');
			if (($argv[4] ?? '') === '-alias') unset($this->devices[$name]['inet'][$address]);
			else $this->devices[$name]['inet'][$address] = (int)$bits;
		}
		return new CommandOutput(0, '');
	}

	public function text(): string {
		$text = '';
		foreach ($this->devices as $name => $device) {
			$text .= "$name: flags=8843<" . ($device['up'] ? 'UP,' : '') . "BROADCAST,RUNNING> metric 0 mtu {$device['mtu']}\n\tether {$device['mac']}\n";
			foreach ($device['inet'] as $address => $bits) $text .= "\tinet $address/$bits\n";
		}
		return $text;
	}
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-rebuild-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$config = static fn(string $lagg, string $extra = '') => $store->save('<freesense format="2.0"><interfaces><wan><if>em0</if><enable/><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></wan>'
		. '<lan><if>bridge0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>fd00:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
		. '<opt1><if>em1</if><enable/></opt1><opt2><if>em2</if><enable/></opt2></interfaces>'
		. "<laggs><lagg><members>em3</members><proto>$lagg</proto><descr>Up</descr><laggif>lagg0</laggif></lagg></laggs>"
		. '<bridges><bridged><members>opt1,opt2</members><bridgeif>bridge0</bridgeif></bridged></bridges>' . $extra . '</freesense>');
	$config('failover');
	$kernel = new RebuildKernel();
	$kernel->add('em3');
	$collector = IfconfigFixture::collector(static fn(): string => $kernel->text());
	$service = new DeviceService($collector, $kernel->run(...), new PrivateServiceState("$dir/run"));
	$apply = static fn(bool $createOnly = false, bool $retry = true): array => $service->apply($store->document(), $createOnly, $retry);

	// Unequal member MTUs: the first build levels them, and the next one finds nothing to rebuild.
	unset($kernel->devices['em2']);
	$first = $apply();
	rebuildCheck($first['changed'] === ['lagg0', 'bridge0'] && $first['failed'] === [], json_encode($first));
	$kernel->add('em2', 1500);
	$kernel->devices['em1']['mtu'] = 9000;
	$kernel->devices['bridge0']['mtu'] = 9000;
	$kernel->devices['bridge0']['inet'] = ['192.0.2.1' => 24];
	$kernel->ran = [];
	// A member that appears joins the running bridge: no destroy, the smaller MTU wins, the address stays.
	$second = $apply(true);
	rebuildCheck($second['changed'] === [] && !preg_grep('/destroy|create/', $kernel->ran), implode('; ', $kernel->ran));
	rebuildCheck(in_array('ifconfig bridge0 mtu 1500', $kernel->ran, true) && in_array('ifconfig bridge0 addm em2', $kernel->ran, true)
		&& isset($kernel->devices['bridge0']['inet']['192.0.2.1']), implode('; ', $kernel->ran));
	$kernel->ran = [];
	rebuildCheck($apply()['changed'] === [] && $kernel->ran === [], 'An unchanged bridge was touched: ' . implode('; ', $kernel->ran));

	// The second boot pass never destroys, even when the settings differ.
	$config('lacp');
	$kernel->ran = [];
	rebuildCheck($apply(true)['changed'] === [] && !preg_grep('/destroy/', $kernel->ran), implode('; ', $kernel->ran));

	// A refused rebuild puts the previous device back and says so; events do not retry it, a save does.
	$kernel->refuse = 'laggproto lacp';
	$refused = $apply();
	rebuildCheck(isset($kernel->devices['lagg0']) && $refused['failed'] === ['lagg0'] && $refused['changed'] === ['lagg0']
		&& str_contains($refused['pending']['lagg0'], 'previous settings were restored'), json_encode($refused));
	rebuildCheck(str_contains(DeviceCommand::report($refused), 'lagg0: FreeBSD refused'), DeviceCommand::report($refused));
	$kernel->ran = [];
	$event = $apply(retry: false);
	rebuildCheck($kernel->ran === [] && $event['failed'] === ['lagg0'], 'An event retried a refused build: ' . implode('; ', $kernel->ran));
	$kernel->refuse = '';
	rebuildCheck($apply()['changed'] === ['lagg0'] && $apply(retry: false)['failed'] === [], 'A save did not retry.');

	// One device that cannot be removed stays pending and does not stop the others.
	$store->update(static fn(string $xml): string => str_replace('</freesense>', '<vlans><vlan><if>em0</if><tag>5</tag><vlanif>em0.5</vlanif></vlan></vlans></freesense>', $xml));
	$apply();
	$store->update(static fn(string $xml): string => preg_replace(['#<vlans>.*</vlans>#', '#<laggs>.*</laggs>#'], '', $xml));
	$kernel->refuse = 'lagg0 destroy';
	$removal = $apply();
	rebuildCheck($removal['removed'] === ['em0.5'] && $removal['failed'] === ['lagg0'], json_encode($removal));
	$kernel->refuse = '';
	rebuildCheck($apply()['removed'] === ['lagg0'], 'The stuck device was not removed later.');

	// A rebuilt assigned device gets its saved addresses back, and the other owners follow in their own process.
	$config('failover', '<ignored/>');
	$store->update(static fn(string $xml): string => str_replace('<members>opt1,opt2</members>', '<members>opt1</members>', $xml));
	$kernel->ran = [];
	$activation = new DeviceActivation($service, $kernel->run(...));
	$result = $activation->apply($store->document());
	rebuildCheck(in_array('bridge0', $result['changed'], true), json_encode($result));
	foreach (['ifconfig bridge0 inet 192.0.2.1/24 up', 'ifconfig bridge0 inet6 fd00:1::1 prefixlen 64 alias'] as $line) {
		rebuildCheck(in_array($line, $kernel->ran, true), "Missing $line: " . implode('; ', $kernel->ran));
	}
	rebuildCheck(preg_grep('#\Adaemon -f /usr/local/sbin/freesense-devices follow .*bridge0#', $kernel->ran) !== [], implode('; ', $kernel->ran));
	$followers = array_map(static fn(array $argv): string => basename($argv[0]) . ' ' . implode(' ', array_slice($argv, 1)),
		DeviceActivation::followers($store->document(), ['bridge0']));
	rebuildCheck($followers[0] === 'freesense-config apply-nics', 'Rebuilt devices reconcile their physical NIC settings.');
	rebuildCheck(in_array('freesense-static-routes start', $followers, true) && in_array('freesense-ipsec apply', $followers, true), implode('; ', $followers));

	// Virtual IPs on the rebuilt device come back although its MAC address changed with it.
	$store->update(static fn(string $xml): string => str_replace('</freesense>', '<virtualip><vip><mode>ipalias</mode><interface>lan</interface>'
		. '<uniqid>5f0000000000a</uniqid><subnet_bits>32</subnet_bits><subnet>192.0.2.10</subnet></vip></virtualip></freesense>', $xml));
	$virtual = new VirtualIpService($store, $collector, $kernel->run(...), static fn(): string => '100.1', static function (): void {});
	$virtual->apply($store->document(), \FreeSense\Network\VirtualIp\VirtualIps::draft($store->document())['revision']);
	rebuildCheck(isset($kernel->devices['bridge0']['inet']['192.0.2.10']), 'The alias was not applied.');
	$kernel->run(['/sbin/ifconfig', 'bridge0', 'destroy']);
	$kernel->add('bridge0');
	$kernel->run(['/sbin/ifconfig', 'bridge0', 'up']);
	$kernel->run(['/sbin/ifconfig', 'bridge0', 'inet', '192.0.2.1/24']);
	$problems = (new DeviceActivation($service, static fn(): CommandOutput => new CommandOutput(0, '')))->follow($store, ['bridge0'], $virtual);
	rebuildCheck($problems === [] && isset($kernel->devices['bridge0']['inet']['192.0.2.10']), 'Virtual IP not restored: ' . implode(' ', $problems));

	// CARP standby turns a VXLAN off in place; what is built on it stays.
	$config('failover', '<vxlans><vxlan><if>wan</if><ipproto>inet</ipproto><mode>unicast</mode><vni>5</vni><remote-addr>198.51.100.9</remote-addr>'
		. '<vxlanif>vxlan0</vxlanif></vxlan></vxlans>');
	$shared = ConfigurationDocument::parse(str_replace('</freesense>', '<virtualip><vip><mode>ipalias</mode><interface>wan</interface>'
		. '<uniqid>5f0000000000b</uniqid><subnet_bits>32</subnet_bits><subnet>198.51.100.30</subnet></vip></virtualip></freesense>', $store->read()));
	$record = ['if' => '_vip5f0000000000b'] + DeviceCatalog::records($store->document(), new VxlanKind())[0];
	$unit = static fn(bool $held) => (new VxlanKind(standby: static fn(): bool => $held))->units($record, $shared, $collector->collect()->devices)[0];
	rebuildCheck($unit(false)->up === true && $unit(true)->up === false && $unit(false)->digest() === $unit(true)->digest()
		&& !str_contains(json_encode($unit(true)->commands), '"up"'), 'CARP state changes the VXLAN identity.');
	$apply();
	$kernel->devices['vxlan0']['up'] = false;
	$kernel->ran = [];
	$apply();
	rebuildCheck($kernel->ran === ['ifconfig vxlan0 up'], 'Standby change rebuilt the tunnel: ' . implode('; ', $kernel->ran));

	// Address events reach tunnels, but a tunnel's own address does not call back.
	rebuildCheck(DeviceCommand::follows($store->document(), 'em0') && !DeviceCommand::follows($store->document(), 'vxlan0'), 'Address events.');
	$config('failover');
	rebuildCheck(!DeviceCommand::follows($store->document(), 'em0'), 'Without tunnels an address event has nothing to do.');
	$devd = file_get_contents(dirname(__DIR__) . '/src/usr/local/etc/devd/freesense-linkup.conf');
	rebuildCheck(str_contains($devd, 'ADDR_ADD') && str_contains($devd, 'freesense-devices address $subsystem'), 'No address event rule.');
	echo "Device rebuild tests passed.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($dir);
}
