<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Firewall\ForwardPolicy;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
function verify(bool $condition, string $message): void { if (!$condition) throw new LogicException($message); }
function decline(callable $attempt): void {
	try { $attempt(); } catch (DomainException|InvalidArgumentException|RuntimeException) { return; }
	throw new LogicException('Unsafe virtual address operation succeeded.');
}
$links = '<interfaces><wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.2</upstream4>'
	. '<ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>2001:db8:2::2</upstream6></wan>'
	. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces><routing6><enable/></routing6>';
$doc = ConfigurationDocument::parse('<freesense format="2.0">' . $links . '</freesense>');
$a = ['id'=>str_repeat('a',32), 'role'=>'lan','address'=>'192.0.2.20','description'=>'Local printer'];
$b = ['id'=>str_repeat('b',32), 'role'=>'wan','address'=>'198.51.100.20'];
$c = ['id'=>str_repeat('c',32), 'role'=>'lan','address'=>'2001:db8:1::20'];
$save = static fn(array $rows): array => VirtualIps::replace($doc, VirtualIps::draft($doc)['revision'], $rows);
$empty = VirtualIps::draft($doc);
foreach (['192.0.2.1','192.0.2.15/32','127.0.0.1','::1','fe80::5','2001:db8:1::1','2001:db8:1::6/128'] as $bad) {
	decline(fn() => $save([array_replace($a,['address'=>$bad])]));
}
// With a mask, the network and broadcast addresses are refused (pinned saveVIP).
decline(fn() => $save([array_replace($a,['address'=>'192.0.2.0','subnet_bits'=>'24'])]));
decline(fn() => $save([array_replace($a,['address'=>'192.0.2.255','subnet_bits'=>'24'])]));
decline(fn() => $save([array_replace($b,['address'=>'198.51.100.2'])]));
decline(fn() => $save([$a, array_replace($a,['id'=>$b['id']])]));
decline(fn() => $save([array_replace($a, ['role'=>'opt1'])]));
decline(fn() => $save([array_replace($a, ['description'=>str_repeat('x',201)])]));
$state = $save([$a,$b,array_replace($c,['address'=>'2001:0db8:1:0:0:0:0:20'])]);
$read = static fn(array $row): array => ['id'=>$row['id'], 'role'=>$row['role'], 'address'=>$row['address']]
	+ (isset($row['description']) ? ['description'=>$row['description']] : []);
verify($state['addresses'] === [$read($a),$read($b),$read($c)], 'Fresh XML did not store canonical ordered hosts.');
decline(fn() => VirtualIps::replace($doc,$empty['revision'],[]));
verify(array_keys(VirtualIps::choices($doc,'wan',4)) === [$b['id']], 'WAN options leaked another role or family.');
$forward = ['id'=>str_repeat('d',32),'enabled'=>true,'protocol'=>'tcp','target'=>'192.0.2.2','public_port'=>20443,'target_port'=>443];
$named = array_replace($forward, ['id'=>str_repeat('e',32),'public_vip'=>$b['id'],'target'=>'192.0.2.3']);
$maps = static fn(array $rows): array => PortForwards::replace($doc,PortForwards::draft($doc)['revision'],$rows);
$maps([$forward,$named]); $policy = ForwardPolicy::fromDocument($doc);
verify(ForwardPolicy::fromInput($policy->input)->redirects === $policy->redirects && str_contains($policy->redirects,'198.51.100.20 port 20443'),
	'Named WAN address was not frozen in the translation.');
foreach ([$c['id']=>'192.0.2.20', $b['id']=>'192.0.2.20'] as $id=>$address) {
	decline(fn() => ForwardPolicy::fromInput(array_replace($policy->input, ['public_vips'=>[$id=>$address]])));
}
decline(fn() => $save([$a,$c]));
decline(fn() => $maps([array_replace($forward,['target'=>$a['address']])]));
decline(fn() => $save([$a,$b,$c,['id'=>str_repeat('1',32),'role'=>'lan','address'=>$forward['target']]]));
decline(fn() => $maps([$named, array_replace($named,['id'=>$forward['id']])]));
$maps([]);
$backup = $doc->saveXML();
$dhcp = ConfigurationDocument::parse(str_replace('</freesense>',
	'<dhcpd><lan><enable/><range><from>192.0.2.18</from><to>192.0.2.22</to></range></lan></dhcpd></freesense>',$backup));
decline(fn()=>ServerConfig::fromSaved($dhcp));
VirtualIps::replace($dhcp,VirtualIps::draft($dhcp)['revision'],[$b,$c]);
verify(ServerConfig::fromSaved($dhcp) !== null, 'Could not repair a conflicting address by removing it.');
$one = ['id'=>str_repeat('d',32),'enabled'=>true,'external'=>'203.0.113.20','internal'=>'192.0.2.64/30','destination'=>'any'];
OneToOneMappings::replace($doc, OneToOneMappings::draft($doc)['revision'], [$one]);
decline(fn()=>$save([$a,$b,$c,['id'=>str_repeat('1',32),'role'=>'lan','address'=>'192.0.2.65']]));
decline(fn()=>OneToOneMappings::replace($doc, OneToOneMappings::draft($doc)['revision'], [array_replace($one,['internal'=>'192.0.2.20','external'=>'203.0.113.20'])]));
// Inject only native I/O. Save, permissions checks and generation rollback use real atomic files.
$dir = rtrim(sys_get_temp_dir(), '/') . '/fs-vip-' . bin2hex(random_bytes(8)); mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$kernel = ['em0'=>['192.0.2.1'=>24,'2001:db8:1::1'=>64], 'em1'=>['198.51.100.1'=>24,'2001:db8:2::1'=>64]];
	$mac = ['em0'=>'02:00:00:12:00:01', 'em1'=>'02:00:00:12:00:02'];
	$interfaces = IfconfigFixture::collector(static function () use (&$kernel,&$mac): string {
		$text = '';
		foreach ($kernel as $device=>$ips) {
			$text .= "$device: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tether $mac[$device]\n";
			foreach ($ips as $ip=>$prefix) $text .= "\t" . (str_contains($ip, ':') ? 'inet6 ' : 'inet ') . "$ip/$prefix\n";
		}
		return $text;
	});
	$fail = null; $calls = [];
	$command = static function (array $args) use (&$kernel,&$fail,&$calls): CommandOutput {
		[$tool,$device,$family,$cidr,$op] = $args;
		verify($tool === '/sbin/ifconfig' && in_array($op,['alias','-alias'],true), 'Unexpected native command.');
		[$ip,$prefix] = array_pad(explode('/',$cidr),2,null);
		$calls[] = $args;
		if ($fail === $ip) return new CommandOutput(1,'');
		if ($op === 'alias') $kernel[$device][$ip] = (int)$prefix; else unset($kernel[$device][$ip]);
		return new CommandOutput(0,'');
	};
	$service = new VirtualIpService($store,$interfaces,$command,static fn():string=>'100.2');
	$generation = $service->apply($doc,VirtualIps::draft($doc)['revision'])['active'];
	verify(count($calls) === 3 && $kernel['em0'][$c['address']] === 128, 'Did not create exact host prefixes.');
	$service->apply($doc,VirtualIps::draft($doc)['revision']);
	verify(count($calls) === 3, 'Idempotent apply wrote to the kernel.');
	$receipt = new VirtualIpReceipt($dir);
	$record = $receipt->read();
	verify($record['owned'][$a['id']]['hardware'] === $mac['em0'], 'Kernel owner identity missing.');
	$mac['em0'] = '02:00:00:12:00:ff';
	decline(fn()=>$service->apply($doc,VirtualIps::draft($doc)['revision']));
	verify(isset($kernel['em0'][$a['address']]) && count($calls) === 3, 'Repurposed NIC was mutated.');
	$mac['em0'] = '02:00:00:12:00:01';
	$new = ['id'=>str_repeat('1',32),'role'=>'wan','address'=>'198.51.100.24'];
	$fail=$new['address']; $next=$save([$b,$new]);
	decline(fn()=>$service->apply($doc,$next['revision']));
	verify($service->status()['active'] === $generation && isset($kernel['em0'][$a['address']],$kernel['em0'][$c['address']]), 'Partial change did not recover last confirmation.');
	$fail=null; $kernel['em1'][$new['address']]=32;
	decline(fn()=>$service->apply($doc,$next['revision']));
	verify(isset($kernel['em1'][$new['address']]),'Claimed or deleted a pre-existing alias.');
	unset($kernel['em1'][$new['address']]);
	$changed=$service->apply($doc,$next['revision']);
	verify($service->apply($doc,$changed['active'],true)['active'] === $generation, 'Rollback lost the review.');
	// Recover a kernel change checkpointed before its proposed generation was confirmed.
	$record=$receipt->read(); unset($record['owned'][$a['id']],$kernel['em0'][$a['address']]);
	$partial=VirtualIps::approvedLinks($doc,[$new])[$new['id']];
	$record['owned'][$new['id']]=$partial + ['hardware'=>$mac['em1']];
	$kernel['em1'][$new['address']]=32; $receipt->save($record);
	$service->start($doc,4);
	verify(isset($kernel['em0'][$a['address']]) && !isset($kernel['em1'][$new['address']]),'Interrupted change did not restore its confirmed generation.');
	$record=$receipt->read(); $record['boot']='90.0'; $receipt->save($record);
	unset($kernel['em1'][$b['address']],$kernel['em0'][$a['address']],$kernel['em0'][$c['address']]);
	$service->start($doc,4);
	verify(isset($kernel['em1'][$b['address']],$kernel['em0'][$a['address']]) && !isset($kernel['em0'][$c['address']]),'Cold IPv4 replay did not isolate the confirmed family.');
	$service->start($doc,6);
	verify(isset($kernel['em0'][$c['address']]) && !isset($kernel['em1'][$new['address']]),'Cold IPv6 replay used an unrelated draft.');
	chmod($dir . '/virtual-ip-ownership.json',0644);
	decline(fn()=>$receipt->read());
} finally {
	foreach (glob($dir . '/*') as $file) unlink($file);
	rmdir($dir);
}
echo "Virtual IP validation, dependencies, native identity, failures and recovery passed.\n";

