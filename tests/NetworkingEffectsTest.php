<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * System > Advanced > Networking switches that now have an effect: Allow IPv6 (firewall block, resolver transport), IPv6 DNS
 * entry (the resolver's own host entry), RADVD Debug (radvd -d), Reset All States (WAN address change), and the 1.2 importer
 * marker that keeps a pinned file's IPv6 block. Native commands are fakes.
 */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\ResolverConfig;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\Ipv6Blocking;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Automatic\WanAddressStates;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisementDaemon;
use FreeSense\Network\Interfaces\WanLeaseObserver;
use FreeSense\System\CommandOutput;
use FreeSense\System\Networking\NetworkingSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';
require_once __DIR__ . '/IfconfigFixture.php';

function effectCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

// 1. Allow IPv6 off blocks every IPv6 packet after the loopback pass; on, the compiled text is unchanged.
$lan = '<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces>';
$compile = static fn(string $system, string $extra = ''): SavedCandidate => SavedCandidate::fromDocument(
	ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fs-test</hostname>' . $system . '</system>' . $lan . $extra . '</freesense>'));
$allowed = $compile('');
$pinnedOn = $compile('<ipv6allow/>');
$blocked = $compile('<noipv6allow/>');
effectCheck($allowed->text === $pinnedOn->text && $allowed->ipv6 === null && !isset($allowed->input()['ipv6_blocked']), 'Allowed IPv6 adds nothing to the policy.');
$line = PolicyPreview::LOOPBACK . "\n";
effectCheck(substr_count($allowed->text, $line) === 1 && withoutHostDefaults($blocked->text) === str_replace($line,
	$line . "block drop quick inet6 all\n", withoutHostDefaults($allowed->text))
	&& !str_contains($blocked->text, 'inet6 from (self)'),
	'IPv6 off inserts exactly the block after the loopback pass.');
effectCheck($blocked->input()['ipv6_blocked'] === true && SavedCandidate::fromInput($blocked->ruleRevision, $blocked->natRevision, $blocked->input())->text === $blocked->text,
	'The block is part of the confirmed compiler input and replays from the journal.');
$logged = $compile('<noipv6allow/>', '<syslog><logdefaultblock/></syslog>');
effectCheck(str_contains($logged->text, "block drop log quick inet6 all\n"), 'Default block logging logs the IPv6 block too.');
$noLan = SavedCandidate::fromInput(str_repeat('a', 64), str_repeat('b', 64), ['lan' => null, 'rules' => [], 'nat' => null, 'ipv6_blocked' => true]);
effectCheck($noLan->text === (new DefaultRuleLogging())->base() . "block drop quick inet6 all\n", 'Without a LAN the policy still blocks IPv6.');
foreach ([false, 'yes', 1] as $bad) {
	try {
		Ipv6Blocking::fromInput($bad);
		throw new LogicException('A malformed journal value must be refused.');
	} catch (InvalidArgumentException) {
	}
}
$preview = SavedCandidate::previewRules(ConfigurationDocument::parse('<freesense format="2.0"><system><noipv6allow/></system>' . $lan . '</freesense>'), []);
effectCheck(str_contains($preview, "block drop quick inet6 all\n"), 'The rules preview shows the IPv6 block.');

// 2. The resolver: Allow IPv6 off means no IPv6 listener or transport; the own name gets the LAN addresses unless IPv6 DNS entry.
$v6Interfaces = '<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	. '<wan><enable/><if>em1</if><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>2001:db8:2::2</upstream6></wan></interfaces><routing6><enable/></routing6>';
$observed = IfconfigFixture::snapshot("lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 16384\n\tinet6 ::1/128\n"
	. "em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n\tinet6 2001:db8:1::1/64\n");
$resolver = static fn(string $system, string $unbound = '') => ResolverConfig::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"><system>' . $system . '</system>'
	. $v6Interfaces . '<unbound><enable/><active_interface>lo0,lan</active_interface>' . $unbound . '</unbound></freesense>'), $observed)->render('/var/run/freesense-resolver');
$on = $resolver('<hostname>FW</hostname><domain>Example.Test</domain>');
effectCheck(str_contains($on, "do-ip6: yes\n") && str_contains($on, "interface: ::1\n") && str_contains($on, "interface: 2001:db8:1::1\n")
	&& str_contains($on, "local-data: \"fw.example.test. A 192.0.2.1\"\n") && str_contains($on, "local-data: \"fw.example.test. AAAA 2001:db8:1::1\"\n")
	&& str_contains($on, "local-data-ptr: \"192.0.2.1 fw.example.test.\"\n"), 'The resolver serves IPv6 and the own name on both LAN addresses.');
$noAaaa = $resolver('<hostname>fw</hostname><domain>example.test</domain><ipv6dontcreatelocaldns/>');
effectCheck(str_contains($noAaaa, 'fw.example.test. A 192.0.2.1') && !str_contains($noAaaa, 'fw.example.test. AAAA') && str_contains($noAaaa, "interface: 2001:db8:1::1\n"),
	'IPv6 DNS entry drops only the own AAAA record.');
$off = $resolver('<hostname>fw</hostname><domain>example.test</domain><noipv6allow/>', '<forwarder>2001:db8::53</forwarder>');
effectCheck(str_contains($off, "do-ip6: no\n") && !str_contains($off, 'interface: ::1') && !str_contains($off, 'interface: 2001:db8:1::1')
	&& !str_contains($off, 'AAAA') && !str_contains($off, '::1/128') && str_contains($off, 'fw.example.test. A 192.0.2.1'),
	'Allow IPv6 off: the resolver neither listens, answers nor forwards over IPv6.');
effectCheck(!str_contains($resolver(''), 'local-data:') && !str_contains($resolver('<hostname>fw</hostname>'), 'local-data:')
	&& !str_contains($resolver('<hostname>bad..name</hostname><domain>example.test</domain>'), 'local-data:'), 'Without a valid host name and domain there is no own entry.');

// 3. RADVD Debug: the debug level joins the radvd argument vector; the other vector stays accepted for stopping a running child.
$plain = RouterAdvertisementDaemon::arguments(false);
$debug = RouterAdvertisementDaemon::arguments(true);
effectCheck(!in_array('-d', $plain, true) && $debug === [...$plain, '-d', RouterAdvertisementDaemon::DEBUG_LEVEL] && in_array('-n', $debug, true),
	'RADVD Debug adds -d to the foreground radvd.');

// 4. Reset All States: on a WAN address change kill every state, otherwise only the former address's states.
$ran = [];
$exit = 0;
$states = new WanAddressStates(static function (array $argv, int $limit) use (&$ran, &$exit): CommandOutput {
	$ran[] = $argv;
	return new CommandOutput($exit, '');
});
$pfctl = static fn(string ...$args): array => ['/usr/bin/timeout', '-k', '1', (string)WanAddressStates::TIMEOUT, '/sbin/pfctl', ...$args];
effectCheck($states->afterChange(null, '198.51.100.2', true) === WanAddressStates::NONE && $states->afterChange('198.51.100.2', '198.51.100.2', true) === WanAddressStates::NONE
	&& $ran === [], 'A first or unchanged address kills nothing.');
effectCheck($states->afterChange('198.51.100.2', '198.51.100.7', true) === WanAddressStates::ALL && $ran === [$pfctl('-F', 'states')], 'Reset All States flushes the state table.');
$ran = [];
effectCheck($states->afterChange('198.51.100.2', '198.51.100.7', false) === WanAddressStates::FORMER
	&& $ran === [$pfctl('-k', '198.51.100.2'), $pfctl('-k', '0.0.0.0/0', '-k', '198.51.100.2')], 'Otherwise the states from and to the former address are killed.');
foreach ([['198.51.100.2; reboot', '198.51.100.7'], ['198.51.100.2', '-F']] as [$before, $after]) {
	try {
		$states->afterChange($before, $after, false);
		throw new LogicException('A malformed address must be refused.');
	} catch (RuntimeException) {
	}
}
$exit = 1;
try {
	$states->afterChange('198.51.100.2', '198.51.100.7', true);
	throw new LogicException('A pfctl failure must be reported.');
} catch (RuntimeException $error) {
	effectCheck($error->getMessage() === 'The firewall state table could not be updated.', 'The failure has the fixed message.');
}
effectCheck(WanAddressStates::message(WanAddressStates::ALL, '198.51.100.2') === 'IP Address has changed, killing all states (ip_change_kill_states is set).'
	&& WanAddressStates::message(WanAddressStates::FORMER, '198.51.100.2') === 'IP Address has changed, killing states on former IP Address 198.51.100.2.'
	&& WanAddressStates::message(WanAddressStates::NONE, null) === null, 'The pinned log lines.');

// The lease observer reads the switch from the saved configuration and never fails the loop.
$dir = sys_get_temp_dir() . '/freesense-net-effects-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname><ip_change_kill_states/></system><interfaces/></freesense>');
	$exit = 0;
	$ran = [];
	$lines = [];
	$log = static function (string $line, int $priority) use (&$lines): void {
		$lines[] = [$priority, $line];
	};
	effectCheck(WanLeaseObserver::afterAddressChange($dir, null, '198.51.100.2', $states, $log) === '198.51.100.2' && $ran === [] && $lines === [],
		'The first lease only records the address.');
	effectCheck(WanLeaseObserver::afterAddressChange($dir, '198.51.100.2', '198.51.100.7', $states, $log) === '198.51.100.7' && $ran === [$pfctl('-F', 'states')]
		&& $lines === [[LOG_NOTICE, 'IP Address has changed, killing all states (ip_change_kill_states is set).']], 'With the switch set every state is flushed and logged.');
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><interfaces/></freesense>');
	$ran = [];
	$lines = [];
	WanLeaseObserver::afterAddressChange($dir, '198.51.100.7', '198.51.100.9', $states, $log);
	effectCheck(count($ran) === 2 && $lines === [[LOG_NOTICE, 'IP Address has changed, killing states on former IP Address 198.51.100.7.']],
		'Without it only the former address is reset.');
	$exit = 1;
	$lines = [];
	effectCheck(WanLeaseObserver::afterAddressChange($dir, '198.51.100.9', '198.51.100.10', $states, $log) === '198.51.100.10'
		&& $lines === [[LOG_WARNING, 'The firewall states of the former WAN address could not be reset.']], 'A pfctl failure is logged and the new address is kept.');
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (!in_array(basename($entry), ['.', '..'], true) && is_file($entry)) {
			unlink($entry);
		}
	}
	@rmdir($dir);
}

// 5. The 1.2 importer keeps a pinned file's IPv6 block: pinned 1.2 blocked IPv6 unless ipv6allow was present.
$import = static fn(string $system): DOMDocument => ConfigurationDocument::parse(
	ConfigurationImporter12::import('<?xml version="1.0"?><freesense><version>24.5</version><system><hostname>fw</hostname>'
	. $system . '</system></freesense>')['xml']);
effectCheck(!NetworkingSettings::ipv6Allowed($import('')) && str_contains($import('')->saveXML(), '<noipv6allow/>'), 'A pinned file without ipv6allow keeps IPv6 blocked.');
effectCheck(NetworkingSettings::ipv6Allowed($import('<ipv6allow/>')) && !str_contains($import('<ipv6allow/>')->saveXML(), 'noipv6allow'),
	'A pinned file with ipv6allow keeps IPv6.');

echo "Networking effects checks passed.\n";
