<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\System\AdvancedNetworkForm;
use FreeSense\Http\System\AdvancedNetworkPage;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\System\Networking\ArpLogSuppression;
use FreeSense\System\Networking\Dhcp6Duid;
use FreeSense\System\Networking\DuidFile;
use FreeSense\System\Networking\Ipv6AddressPreference;
use FreeSense\System\Networking\NetworkingApplier;
use FreeSense\System\Networking\NetworkingSettings;
use FreeSense\System\Sysctl\SysctlKernel;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/SysctlFakeHost.php';

function netCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function netField(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		netCheck($error->field === $field, "Expected the error on $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a field error on $field.");
}

// 1. DUID value object: the four composed types, raw normalisation, boundaries and refusals.
$llt = Dhcp6Duid::fromParts(1, ['ipv6duidllt_time' => '1000000000', 'ipv6duidllt_ll' => '00:11:22:33:44:55']);
netCheck($llt?->value === '0e:00:00:01:00:01:3b:9a:ca:00:00:11:22:33:44:55' && $llt->type() === 1, 'DUID-LLT is composed with the Ethernet hardware type.');
$en = Dhcp6Duid::fromParts(2, ['ipv6duiden_en' => '9', 'ipv6duiden_id' => 'AA-bb:c']);
netCheck($en?->value === '09:00:00:02:00:00:00:09:aa:bb:0c' && $en->type() === 2, 'DUID-EN pads and lowercases the identifier.');
$ll = Dhcp6Duid::fromParts(3, ['ipv6duidll' => '00-11-22-33-44-55']);
netCheck($ll?->value === '0a:00:00:03:00:01:00:11:22:33:44:55' && $ll->type() === 3, 'DUID-LL accepts dashes.');
foreach (['12345678-1234-1234-1234-123456789abc', '12345678123412341234123456789ABC'] as $uuid) {
	$u = Dhcp6Duid::fromParts(4, ['ipv6duiduuid' => $uuid]);
	netCheck($u?->value === '12:00:00:04:12:34:56:78:12:34:12:34:12:34:12:34:56:78:9a:bc' && $u->type() === 4, 'DUID-UUID with or without dashes.');
}
netCheck(Dhcp6Duid::fromParts(0, ['global-v6duid' => ' '])?->value === null && Dhcp6Duid::fromParts(1, [])?->value === null && Dhcp6Duid::fromParts(2, [])?->value === null
	&& Dhcp6Duid::fromParts(3, [])?->value === null && Dhcp6Duid::fromParts(4, [])?->value === null, 'Blank fields mean no DUID.');
// Raw: with or without the length prefix, mixed case and separators, single digit octets.
foreach (['0e:00:00:01:00:01:3b:9a:ca:00:00:11:22:33:44:55', '00:01:00:01:3b:9a:ca:00:00:11:22:33:44:55', '0E-00-00-01-00-01-3B-9A-CA-00-00-11-22-33-44-55',
	'0e:0:0:1:0:1:3b:9a:ca:0:0:11:22:33:44:55'] as $raw) {
	netCheck(Dhcp6Duid::parse($raw)->value === $llt->value, "$raw must normalise to the DUID-LLT.");
}
netCheck(Dhcp6Duid::isValid('09:00:00:02:00:00:00:09:aa:bb:cc') && Dhcp6Duid::isValid('00:05:01:02:03') && !Dhcp6Duid::isValid(''), 'Validity helper.');
// Boundaries by type and length.
$octets = static fn(string $prefix, int $count): string => $prefix . ':' . implode(':', array_fill(0, $count, 'ab'));
netCheck(Dhcp6Duid::fromParts(2, ['ipv6duiden_en' => '1', 'ipv6duiden_id' => implode(':', array_fill(0, 124, 'ab'))]) !== null,
	'The longest enterprise identifier (124 octets) is accepted.');
netField(static fn() => Dhcp6Duid::fromParts(2, ['ipv6duiden_en' => '1', 'ipv6duiden_id' => implode(':', array_fill(0, 125, 'ab'))]), 'ipv6duiden_id');
netCheck(Dhcp6Duid::isValid($octets('00:09', 128)) && !Dhcp6Duid::isValid($octets('00:09', 129)), 'An unknown type may carry up to 130 octets, no more.');
foreach (['00:00:00:00:00:00', $octets('00:01', 13), $octets('00:01:00:01', 11), $octets('00:03:00:01', 5), $octets('00:04', 15), $octets('00:04', 17),
	'zz:00:00:01', '0e:00:00:01:00:01:3b:9a:ca:00:00:11:22:33:44:555', 'a::b', ':'] as $bad) {
	netField(static fn() => Dhcp6Duid::parse($bad), 'global-v6duid');
}
foreach ([[1, ['ipv6duidllt_time' => '4294967296', 'ipv6duidllt_ll' => '00:11:22:33:44:55'], 'ipv6duidllt_time'],
	[1, ['ipv6duidllt_time' => '-1', 'ipv6duidllt_ll' => '00:11:22:33:44:55'], 'ipv6duidllt_time'],
	[1, ['ipv6duidllt_time' => '12', 'ipv6duidllt_ll' => ''], 'ipv6duidllt_ll'],
	[1, ['ipv6duidllt_time' => '12', 'ipv6duidllt_ll' => '00:11:22:33:44'], 'ipv6duidllt_ll'],
	[1, ['ipv6duidllt_time' => '12', 'ipv6duidllt_ll' => '0:1:2:3:4:5'], 'ipv6duidllt_ll'],
	[1, ['ipv6duidllt_time' => '1e3', 'ipv6duidllt_ll' => '00:11:22:33:44:55'], 'ipv6duidllt_time'],
	[2, ['ipv6duiden_en' => '0', 'ipv6duiden_id' => 'aa'], 'ipv6duiden_en'],
	[2, ['ipv6duiden_en' => '4294967296', 'ipv6duiden_id' => 'aa'], 'ipv6duiden_en'],
	[2, ['ipv6duiden_en' => '5', 'ipv6duiden_id' => ''], 'ipv6duiden_id'],
	[2, ['ipv6duiden_en' => '5', 'ipv6duiden_id' => 'aa:xx'], 'ipv6duiden_id'],
	[3, ['ipv6duidll' => 'not a mac'], 'ipv6duidll'], [4, ['ipv6duiduuid' => '1234'], 'ipv6duiduuid'],
	[4, ['ipv6duiduuid' => '12345678-1234-1234-1234-123456789abg'], 'ipv6duiduuid'], [0, ['global-v6duid' => 'nothex'], 'global-v6duid'],
	[7, [], 'ipv6duidtype']] as [$type, $parts, $field]) {
	netField(static fn() => Dhcp6Duid::fromParts($type, $parts), $field);
}
netCheck(Dhcp6Duid::fromParts(1, ['ipv6duidllt_time' => '0', 'ipv6duidllt_ll' => 'ff:ff:ff:ff:ff:ff']) !== null
	&& Dhcp6Duid::fromParts(1, ['ipv6duidllt_time' => '4294967295', 'ipv6duidllt_ll' => '00:00:00:00:00:00']) !== null
	&& Dhcp6Duid::fromParts(2, ['ipv6duiden_en' => '4294967295', 'ipv6duiden_id' => 'aa']) !== null, 'The numeric boundaries are accepted.');
// The editor fields come back out of the stored form.
netCheck($llt->parts() === ['ipv6duidtype' => '1', 'ipv6duidllt_time' => '1000000000', 'ipv6duidllt_ll' => '00:11:22:33:44:55']
	&& $en->parts() === ['ipv6duidtype' => '2', 'ipv6duiden_en' => '9', 'ipv6duiden_id' => 'aa:bb:0c']
	&& $ll->parts() === ['ipv6duidtype' => '3', 'ipv6duidll' => '00:11:22:33:44:55']
	&& Dhcp6Duid::parse('12:00:00:04:12:34:56:78:12:34:12:34:12:34:12:34:56:78:9a:bc')->parts() === ['ipv6duidtype' => '4', 'ipv6duiduuid' => '12345678-1234-1234-1234-123456789abc']
	&& Dhcp6Duid::parse('00:05:01:02:03')->parts() === ['ipv6duidtype' => '0'], 'parts() prefills the editor.');

// 2. Settings: a 1.2 fixture reads, saves minimal changes, keeps unknown and unrelated bytes, keeps the dropped options.
$sectionBytes = static fn(DOMDocument $d, string $tag): string => $d->saveXML((new DOMXPath($d))->query('/freesense/' . $tag)->item(0));
$fixture = '<freesense format="2.0"><system><hostname>fw</hostname><ipv6allow/><sharednet/><prefer_ipv4></prefer_ipv4><use_if_pppoe/>'
	. '<global-v6duid>0e:00:00:01:00:01:3b:9a:ca:00:00:11:22:33:44:55</global-v6duid><future>keep</future></system>'
	. '<diag><ipv6nat><enable/><ipaddr>192.0.2.9</ipaddr></ipv6nat></diag><interfaces><lan><enable/><if>em0</if></lan></interfaces>'
	. '<filter><rule><descr>a &amp; b</descr></rule></filter><other><x>1</x></other></freesense>';
$doc = ConfigurationDocument::parse($fixture);
$current = NetworkingSettings::fromDocument($doc);
netCheck($current->flag('ipv6allow') && $current->flag('sharednet') && $current->flag('prefer_ipv4') && !$current->flag('dhcp6debug')
	&& $current->duid?->value === $llt->value, 'An element present means on, whatever its text.');
netCheck(NetworkingSettings::keptWithoutEditor($doc) === ['ipv6nat' => true, 'use_if_pppoe' => true], 'The dropped options are reported as kept.');
$untouched = [];
foreach (['diag', 'interfaces', 'filter', 'other'] as $tag) {
	$untouched[$tag] = $sectionBytes($doc, $tag);
}
$before = $doc->saveXML();
$current->applyTo($doc);
netCheck($doc->saveXML() === $before, 'Saving unchanged settings leaves the whole file byte for byte.');
$flags = $current->flags;
$flags['dhcp6debug'] = true;
$flags['prefer_ipv4'] = false;
$flags['ipv6allow'] = false;
(new NetworkingSettings($flags, null))->applyTo($doc);
$xml = $doc->saveXML();
netCheck(str_contains($xml, '<dhcp6debug/>') && !str_contains($xml, 'prefer_ipv4') && !str_contains($xml, '<ipv6allow/>')
	&& str_contains($xml, '<noipv6allow/>') && !str_contains($xml, 'global-v6duid')
	&& str_contains($xml, '<use_if_pppoe/>') && str_contains($xml, '<future>keep</future>') && str_contains($xml, '<sharednet/>'), 'Only the changed elements change.');
foreach ($untouched as $tag => $bytes) {
	netCheck($sectionBytes(ConfigurationDocument::parse($xml), $tag) === $bytes, "Section $tag must be byte for byte unchanged (ipv6nat stays in diag).");
}
(new NetworkingSettings($flags, $en))->applyTo($doc);
netCheck(NetworkingSettings::fromDocument($doc)->duid?->value === $en->value, 'A DUID is stored in its normal form.');
$bare = ConfigurationDocument::parse('<freesense format="2.0"><other>keep</other></freesense>');
(new NetworkingSettings(array_merge(array_fill_keys(NetworkingSettings::FLAGS, false), ['sharednet' => true]), null))->applyTo($bare);
netCheck(str_contains($bare->saveXML(), '<system><noipv6allow/><sharednet/></system>'), 'The system section is created when a switch is set; IPv6 off is recorded.');
// Allow IPv6: on without either element (2.0 default), off with the marker, the pinned element wins, turning it on drops the marker.
$v6 = static fn(string $system): bool => NetworkingSettings::ipv6Allowed(ConfigurationDocument::parse('<freesense format="2.0">' . $system . '</freesense>'));
netCheck($v6('') && $v6('<system/>') && $v6('<system><ipv6allow/></system>') && !$v6('<system><noipv6allow/></system>') && $v6('<system><ipv6allow/><noipv6allow/></system>'),
	'Allow IPv6 is on by default, off only with the marker, and the pinned element wins.');
$marked = ConfigurationDocument::parse('<freesense format="2.0"><system><noipv6allow/><keep/></system></freesense>');
netCheck(!NetworkingSettings::fromDocument($marked)->flag('ipv6allow'), 'The marker reads as off.');
$on = NetworkingSettings::fromDocument($marked)->flags;
$on['ipv6allow'] = true;
(new NetworkingSettings($on, null))->applyTo($marked);
netCheck(str_contains($marked->saveXML(), '<system><keep/><ipv6allow/></system>') && NetworkingSettings::ipv6Allowed($marked),
	'Turning IPv6 on writes the pinned element and drops the marker.');
netCheck(!isset(NetworkingSettings::DEFERRED['ipv6allow'], NetworkingSettings::DEFERRED['radvddebug'],
	NetworkingSettings::DEFERRED['ipv6dontcreatelocaldns'], NetworkingSettings::DEFERRED['ip_change_kill_states'])
	&& NetworkingSettings::DEFERRED === [], 'The DHCPv6 client (dhcpcd) uses the last deferred options, so none is saved without an effect.');
netCheck($current->revision() !== NetworkingSettings::fromDocument($doc)->revision()
	&& $current->revision() === NetworkingSettings::fromDocument(ConfigurationDocument::parse($fixture))->revision(),
	'The revision follows the content.');
try {
	new NetworkingSettings(['ipv6allow' => true], null);
	throw new RuntimeException('Incomplete switches must be refused.');
} catch (InvalidArgumentException) {
}
$imported = ConfigurationDocument::parse('<freesense format="2.0"><system><global-v6duid>junk</global-v6duid></system></freesense>');
netCheck(NetworkingSettings::fromDocument($imported)->duid === null, 'An unusable stored DUID reads as none.');

// 3. Native switches: exact argv, order, nothing done when already right, read-back failure, restore.
$host = new SysctlFakeHost();
$applier = new NetworkingApplier(new ArpLogSuppression(new SysctlKernel($host(...))), new Ipv6AddressPreference($host(...)));
$off = new NetworkingSettings(array_fill_keys(NetworkingSettings::FLAGS, false), null);
netCheck($applier->apply($off) === [] && $host->writes() === []
	&& !array_any($host->calls, static fn(array $c): bool => $c[0] === '/etc/rc.d/ip6addrctl'), 'Matching switches cause no write.');
$on = new NetworkingSettings(array_merge(array_fill_keys(NetworkingSettings::FLAGS, false), ['sharednet' => true, 'prefer_ipv4' => true]), null);
$host->calls = [];
netCheck($applier->apply($on) === ['sharednet', 'prefer_ipv4'], 'Both switches change.');
netCheck($host->writes() === ['net.link.ether.inet.log_arp_wrong_iface=0', 'net.link.ether.inet.log_arp_movements=0']
	&& in_array(['/etc/rc.d/ip6addrctl', 'prefer_ipv4'], $host->calls, true) && $host->preferIpv4, 'Exact argv: two sysctl writes and the ip6addrctl script.');
netCheck($host->calls[0] === ['/sbin/sysctl', '-n', 'net.link.ether.inet.log_arp_wrong_iface']
	&& in_array(['/usr/sbin/ip6addrctl', 'show'], $host->calls, true), 'State is read first and read back with fixed argv.');
$host->calls = [];
netCheck($applier->apply($off) === ['sharednet', 'prefer_ipv4'] && $host->oids['net.link.ether.inet.log_arp_movements']['value'] === '1' && !$host->preferIpv4
	&& in_array(['/etc/rc.d/ip6addrctl', 'prefer_ipv6'], $host->calls, true), 'Turning them off restores the kernel defaults.');
// The kernel refuses the second ARP switch: the first is put back and the change is reported as failed.
$host->rejectWrites = ['net.link.ether.inet.log_arp_movements'];
try {
	$applier->apply($on);
	throw new RuntimeException('A refused sysctl must fail.');
} catch (RuntimeException $failure) {
	netCheck(str_contains($failure->getMessage(), 'refused') && $host->oids['net.link.ether.inet.log_arp_wrong_iface']['value'] === '1', 'A refused switch restores its sibling.');
}
$host->rejectWrites = [];
// The first switch holds, the policy script exits cleanly but the table does not change: everything is put back.
$host->rcIgnored = true;
try {
	$applier->apply($on);
	throw new RuntimeException('An unconfirmed policy must fail.');
} catch (RuntimeException $failure) {
	netCheck(str_contains($failure->getMessage(), 'not confirmed') && $host->oids['net.link.ether.inet.log_arp_wrong_iface']['value'] === '1'
		&& $host->oids['net.link.ether.inet.log_arp_movements']['value'] === '1', 'An unconfirmed address policy undoes the ARP change too.');
}
$host->rcIgnored = false;
$host->rcFails = true;
try {
	$applier->apply(new NetworkingSettings(array_merge(array_fill_keys(NetworkingSettings::FLAGS, false), ['prefer_ipv4' => true]), null));
	throw new RuntimeException('A failing script must fail.');
} catch (RuntimeException) {
}
$host->rcFails = false;
$blind = new NetworkingApplier(new ArpLogSuppression(new SysctlKernel(static fn(array $a) => throw new RuntimeException('none'))),
	new Ipv6AddressPreference(static fn(array $a) => throw new RuntimeException('none')));
try {
	$blind->apply($on);
	throw new RuntimeException('A system without the tools cannot confirm.');
} catch (RuntimeException) {
}

// 4. The DUID file.
$tmp = sys_get_temp_dir() . '/fs20-duid-' . bin2hex(random_bytes(6));
mkdir($tmp, 0700);
try {
	file_put_contents($tmp . '/duid', hex2bin(str_replace(':', '', $llt->value)));
	netCheck((new DuidFile($tmp . '/duid'))->detected() === $llt->value && (new DuidFile($tmp . '/none'))->detected() === null, 'The detected DUID is read from the binary file.');
	file_put_contents($tmp . '/bad', "\x01\x02garbage");
	file_put_contents($tmp . '/empty', '');
	netCheck((new DuidFile($tmp . '/bad'))->detected() === null && (new DuidFile($tmp . '/empty'))->detected() === null, 'An invalid or empty file reports no DUID.');
} finally {
	array_map('unlink', glob($tmp . '/*') ?: []);
	rmdir($tmp);
}

// 5. Form: schema, transport validation, execute with an injected applier.
$schema = AdvancedNetworkForm::Save->schema();
netCheck($schema['maxRequestBytes'] === FormInput::limits($schema)[0] && AdvancedNetworkForm::Save->permission() === ApiPermission::EditAdvancedNetwork
	&& AdvancedNetworkForm::Save->path() === '/api/v1/system/advanced/network', 'The command is registered under its page.');
netCheck(array_keys($schema['fields'])[1] === 'radvddebug' && array_search('ipv6duidtype', array_keys($schema['fields']),
	true) < array_search('ipv6allow', array_keys($schema['fields']), true), 'The fields follow the pinned page order.');
$dir = sys_get_temp_dir() . '/fs20-network-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save($fixture);
	$host = new SysctlFakeHost();
	$applier = new NetworkingApplier(new ArpLogSuppression(new SysctlKernel($host(...))), new Ipv6AddressPreference($host(...)));
	$revision = static fn(): string => NetworkingSettings::fromDocument($store->document())->revision();
	$body = static function (array $over = []) use ($revision): array {
		$base = ['revision' => $revision()];
		foreach (NetworkingSettings::FLAGS as $name) {
			$base[$name] = false;
		}
		return $over + $base + ['ipv6duidtype' => '0', 'global-v6duid' => '', 'ipv6duidllt_time' => '', 'ipv6duidllt_ll' => '', 'ipv6duiden_en' => '',
			'ipv6duiden_id' => '', 'ipv6duidll' => '', 'ipv6duiduuid' => ''];
	};
	$submit = static function (array $input, ?Closure $authorize = null) use ($store, $applier): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], AdvancedNetworkForm::Save->schema(), json_encode($input, JSON_THROW_ON_ERROR));
		return AdvancedNetworkForm::Save->execute($store, $values, $authorize ?? static fn() => null, $applier);
	};
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			netCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$stored = $store->read();
	// Field errors shown next to their fields, and nothing written, nothing applied.
	foreach ([[['ipv6duidtype' => '1', 'ipv6duidllt_time' => '12', 'ipv6duidllt_ll' => '00:11'], 'ipv6duidllt_ll'],
		[['ipv6duidtype' => '1', 'ipv6duidllt_time' => '99999999999', 'ipv6duidllt_ll' => '00:11:22:33:44:55'], 'ipv6duidllt_time'],
		[['ipv6duidtype' => '2', 'ipv6duiden_en' => '0', 'ipv6duiden_id' => 'aa'], 'ipv6duiden_en'],
		[['ipv6duidtype' => '3', 'ipv6duidll' => 'zz'], 'ipv6duidll'], [['ipv6duidtype' => '4', 'ipv6duiduuid' => 'abc'], 'ipv6duiduuid'],
		[['ipv6duidtype' => '0', 'global-v6duid' => '12:34'], 'global-v6duid'], [['ipv6duidtype' => '9'], 'ipv6duidtype'],
		[['sharednet' => 'yes'], 'sharednet'], [['radvddebug' => 1], 'radvddebug']] as [$over, $field]) {
		$reject(fn() => $submit($body($over + ['sharednet' => true])), 422, $field);
	}
	$reject(fn() => $submit($body(['extra' => 1])), 422);
	$reject(fn() => $submit($body(['revision' => str_repeat('3', 64)])), 409);
	$reject(fn() => $submit($body(), static fn() => throw new FormError(403, 'forbidden', 'Access withdrawn.')), 403);
	netCheck($store->read() === $stored && $host->writes() === [], 'A refusal writes nothing and applies nothing.');
	// A switch the kernel cannot confirm: 503, configuration unchanged, switch restored.
	$host->rejectWrites = ['net.link.ether.inet.log_arp_movements'];
	$reject(fn() => $submit($body(['sharednet' => true, 'ipv6allow' => true])), 503);
	$host->rejectWrites = [];
	netCheck($store->read() === $stored && $host->oids['net.link.ether.inet.log_arp_wrong_iface']['value'] === '1',
		'An unconfirmed switch keeps the previous configuration and kernel state.');
	// A good save: native switches set and verified, configuration written, the rest untouched.
	$receipt = $submit($body(['sharednet' => true, 'prefer_ipv4' => true, 'ipv6allow' => true, 'dhcp6norelease' => true,
		'ipv6duidtype' => '3', 'ipv6duidll' => '00:11:22:33:44:55']));
	$saved = $store->document();
	$now = NetworkingSettings::fromDocument($saved);
	netCheck($now->flag('sharednet') && $now->flag('prefer_ipv4') && $now->flag('ipv6allow') && $now->flag('dhcp6norelease') && $now->duid?->value === $ll->value
		&& $receipt['revision'] === $now->revision(), 'The settings are saved with the DUID in its normal form.');
	netCheck($receipt['changed'] === ['sharednet', 'prefer_ipv4'], 'The receipt names the switches that changed.');
	netCheck($host->oids['net.link.ether.inet.log_arp_movements']['value'] === '0' && $host->preferIpv4, 'The kernel switches were set.');
	foreach (['diag', 'interfaces', 'filter', 'other'] as $tag) {
		netCheck($sectionBytes($saved, $tag) === $untouched[$tag], "Section $tag stays byte for byte after the page saves.");
	}
	netCheck(str_contains($store->read(), '<use_if_pppoe/>') && str_contains($store->read(), '<future>keep</future>'), 'Unknown and dropped elements stay in the system section.');
	// Clearing the DUID removes the element.
	$submit($body(['sharednet' => true, 'prefer_ipv4' => true, 'ipv6allow' => true, 'dhcp6norelease' => true]));
	netCheck(!str_contains($store->read(), 'global-v6duid'), 'A blank DUID removes the stored value.');
	// The reader.
	$detected = $dir . '/duid';
	file_put_contents($detected, hex2bin(str_replace(':', '', $en->value)));
	$data = (new AdvancedNetworkPage(new DuidFile($detected)))->read($store, $store->document(), AdvancedNetworkForm::PATH)->packet()['body']['data'];
	netCheck($data['detectedDuid'] === $en->value && $data['sharednet'] === true && $data['ipv6duidtype'] === '0' && $data['global-v6duid'] === ''
		&& $data['deferred'] === [] && $data['kept'] === ['ipv6nat' => true, 'use_if_pppoe' => true]
		&& $data['revision'] === NetworkingSettings::fromDocument($store->document())->revision(), 'The reader returns the switches, the detected DUID and the notes.');
	$submit($body(['ipv6duidtype' => '1', 'ipv6duidllt_time' => '5', 'ipv6duidllt_ll' => 'aa:bb:cc:dd:ee:ff', 'sharednet' => true,
		'prefer_ipv4' => true, 'ipv6allow' => true, 'dhcp6norelease' => true]));
	$data = (new AdvancedNetworkPage(new DuidFile($detected)))->read($store, $store->document(), AdvancedNetworkForm::PATH)->packet()['body']['data'];
	netCheck($data['ipv6duidtype'] === '1' && $data['ipv6duidllt_time'] === '5' && $data['ipv6duidllt_ll'] === 'aa:bb:cc:dd:ee:ff',
		'A stored DUID is split back into its editor fields.');

	// 6. Grants and routes.
	$page = 'page-system-advanced-network';
	netCheck(ApiPermission::AdvancedNetwork->permits([$page], []) && ApiPermission::EditAdvancedNetwork->permits([$page], [])
		&& !ApiPermission::EditAdvancedNetwork->permits([$page], [], true) && !ApiPermission::EditAdvancedNetwork->permits([$page, 'user-config-readonly'], [])
		&& !ApiPermission::AdvancedNetwork->permits(['page-system-advanced-sysctl'], []) && !ApiPermission::AdvancedNetwork->permits(['page-system-advanced-firewall'], [])
		&& ApiPermission::AdvancedNetwork->permits([$page], ['system.settings:read']) && !ApiPermission::EditAdvancedNetwork->permits([$page], ['system.settings:read'])
		&& !ApiPermission::AdvancedNetwork->permits([$page], ['dns:read']), 'The pinned grant, scope and read-only rules govern the page.');
	$prefix = dirname(__DIR__) . '/src/usr/local';
	$secret = str_repeat('D', 43);
	$routeDir = sys_get_temp_dir() . '/fs20-network-routes-' . bin2hex(random_bytes(8));
	mkdir($routeDir, 0700);
	try {
		$users = ['reader' => [$page], 'plain' => ['page-system-advanced-sysctl']];
		$xml = '<freesense format="2.0"><system>';
		$keys = '';
		$n = 0;
		foreach ($users as $name => $grants) {
			$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
				. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
			$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
		}
		$routeStore = new ConfigurationStore($routeDir);
		$routeStore->initialize();
		$routeStore->save($xml . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
		$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
		$router = new ManagementRouter($prefix, $routeDir, '', '', 0);
		$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
			$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
			if ($user !== null) {
				$server['HTTP_AUTHORIZATION'] = $bearer($user);
			}
			return $router->dispatch($server)->packet();
		};
		netCheck(ManagementRoute::resolve('/system/advanced/network') === ManagementRoute::Shell
			&& ManagementRoute::resolve('/api/v1/system/advanced/network') === ManagementRoute::CatalogData
			&& ManagementRoute::resolve('/assets/system/advanced-network.js') === ManagementRoute::CatalogAsset, 'The page resolves through the catalogue.');
		netCheck($call('GET', '/system/advanced/network')['status'] === 200 && $call('GET', '/assets/system/advanced-network.js')['status'] === 200,
			'The shell and the module need no credential.');
		netCheck($call('GET', '/api/v1/system/advanced/network')['status'] === 401, 'An unauthenticated read answers 401.');
		$denied = $call('GET', '/api/v1/system/advanced/network', 'plain');
		netCheck($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant answers 403 and no data.');
		$read = $call('GET', '/api/v1/system/advanced/network', 'reader');
		netCheck($read['status'] === 200 && isset($read['body']['data']['revision'], $read['body']['data']['deferred']), 'The grant reads the page data.');
		$put = $call('PUT', AdvancedNetworkForm::PATH, 'plain', ['HTTP_X_FREESENSE_COMMAND' => 'saveAdvancedNetwork',
			'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
		netCheck($put['status'] === 403 && !isset($put['body']['data']), 'A write without the grant answers 403.');
		netCheck(isset(ManagementRouter::systemCommands()['saveAdvancedNetwork']), 'The command is registered with the router.');
	} finally {
		array_map('unlink', array_filter(glob($routeDir . '/{,.}*', GLOB_BRACE) ?: [], 'is_file'));
		rmdir($routeDir);
	}
} finally {
	array_map('unlink', array_filter(glob($dir . '/{,.}*', GLOB_BRACE) ?: [], 'is_file'));
	rmdir($dir);
}
echo "Advanced Networking checks passed.\n";
