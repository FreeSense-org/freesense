<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Ppp\MpdScript;
use FreeSense\Network\Ppp\PppClientConfig;
use FreeSense\Network\Ppp\PppLink;
use FreeSense\Network\Ppp\PppLinks;
use FreeSense\Network\Ppp\PppResetSchedule;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function pppCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function pppRefused(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		pppCheck($error->field === $field, "Expected a refusal of $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

// A pinned 1.2 PPPoE WAN (synthetic): wan/if names the PPP device, ppps/ppp holds the link, cron/item the reset.
$xml = '<freesense format="2.0"><system><hostname>fw</hostname><dnsallowoverride/></system><interfaces>'
	. '<wan><enable/><if>pppoe0</if><descr>WAN</descr><ipaddr>pppoe</ipaddr><blockpriv/></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<ppps><ppp><ptpid>0</ptpid><type>pppoe</type><if>pppoe0</if><ports>em0</ports><username>user@isp</username>'
	. '<password>' . base64_encode('s3cr"t$x') . '</password><provider></provider><hostuniq>abc1</hostuniq><pppoe-reset-type>preset</pppoe-reset-type>'
	. '<future>kept</future></ppp></ppps>'
	. '<cron><item><minute>1</minute><hour>2</hour><mday>*</mday><month>*</month><wday>*</wday><who>root</who><command>/usr/bin/nice -n20 newsyslog</command></item>'
	. '<item><minute>0</minute><hour>0</hour><mday>*</mday><month>*</month><wday>*</wday><who>root</who><command>/var/etc/pppoe_restart_pppoe0</command></item></cron></freesense>';
$doc = ConfigurationDocument::parse($xml);

$rows = PppLinks::all($doc);
pppCheck(count($rows) === 1 && $rows[0]['device'] === 'pppoe0' && $rows[0]['usedBy'] === 'wan' && $rows[0]['nullService'] === true
	&& $rows[0]['hasPassword'] && !isset($rows[0]['password']) && $rows[0]['resetType'] === 'preset' && $rows[0]['resetPreset'] === 'daily'
	&& $rows[0]['links'][0]['port'] === 'em0', 'The pinned record reads back as the editor shape without its password.');

pppCheck(MpdScript::quote("a\"b\$c\\d\ne") === '"a\\"b\\$c\\\\de"' && MpdScript::quote('') === '""', 'mpd quoting matches get_mpd_str().');
pppCheck(PppClientConfig::hostUniq('abc1') === '0x61626331|' && PppClientConfig::hostUniq('0xAB') === '0xab|' && PppClientConfig::hostUniq('a-b') === '',
	'Host-Uniq tags match the pinned encoding.');

// The client configuration of the PPPoE WAN, rendered from the stored record and observed facts.
$link = new PppLink();
$config = $link->config($doc, 'wan', ['em0' => ['mtu' => 1500, 'inet' => []]]);
$text = $config->render();
foreach (['create bundle static wan', 'set iface name pppoe0', 'set iface description "WAN"', 'set iface route default',
	'set iface disable on-demand', 'set iface enable tcpmssfix', 'set iface up-script ' . PppClientConfig::LINKUP,
	'set ipcp enable req-pri-dns', 'create link static wan_link0 pppoe', 'set link disable multilink', 'set link mtu 1492',
	'set auth authname "user@isp"', 'set auth password "s3cr\\"t\\$x"', 'set pppoe service "0x61626331|"', 'set pppoe iface em0', "\topen\n"] as $line) {
	pppCheck(str_contains($text, $line), "The PPPoE client configuration lacks: $line\n$text");
}
pppCheck($config->label() === 'pppoeclient', 'mpd5 starts the pinned label.');

// Save: a new PPTP multilink-free link with per-link fields, then an edit that keeps the password and the unknown element.
$revision = PppLinks::revision($doc);
pppRefused(fn() => PppLinks::save($doc, $revision, null, ['type' => 'pptp', 'links' => [['port' => 'em2', 'gateway' => '']], 'username' => 'u', 'password' => 'p']), 'links');
pppRefused(fn() => PppLinks::save($doc, $revision, null, ['type' => 'pptp', 'links' => [['port' => 'em2', 'gateway' => '198.51.100.1']],
	'username' => '', 'password' => 'p']), 'username');
pppRefused(fn() => PppLinks::save($doc, $revision, null, ['type' => 'ppp', 'links' => [['port' => '/dev/cuaU0'], ['port' => '/dev/cuaU1']], 'phone' => '*99#']), 'links');
pppRefused(fn() => PppLinks::save($doc, $revision, null, ['type' => 'pppoe', 'links' => [['port' => 'em2']], 'username' => 'u', 'password' => 'p',
	'provider' => 'x', 'nullService' => true]), 'nullService');
$before = $doc->saveXML();
pppRefused(fn() => PppLinks::save($doc, $revision, '0', ['type' => 'pptp', 'links' => [['port' => 'em0', 'gateway' => '198.51.100.1']], 'username' => 'u']), 'type');
pppCheck($doc->saveXML() === $before, 'A refused save leaves the document unchanged.');
$created = PppLinks::save($doc, $revision, null, ['type' => 'pptp', 'links' => [['port' => 'em2', 'localip' => '203.0.113.2', 'subnet' => '24',
	'gateway' => '203.0.113.1', 'mtu' => '1400']], 'username' => 'vpn', 'password' => 'pw', 'ondemand' => true, 'idletimeout' => '30', 'descr' => 'Backup']);
pppCheck($created['id'] === '1' && PppLinks::find($doc, '1')['device'] === 'pptp1' && PppLinks::find($doc, '1')['links'][0]['mtu'] === '1400',
	'A new link takes the next ptpid and stores the per-link lists.');
$stored = PppLinks::forDevice($doc, 'pptp1');
pppCheck($stored['localip'] === '203.0.113.2' && $stored['gateway'] === '203.0.113.1' && isset($stored['ondemand']) && $stored['password'] === 'pw',
	'The PPTP record keeps the pinned element names.');
$edited = PppLinks::save($doc, $created['revision'], '0', ['type' => 'pppoe', 'links' => [['port' => 'em0']], 'username' => 'user@isp', 'password' => '',
	'provider' => 'ISP', 'resetType' => 'custom', 'resetHour' => '3', 'resetMinute' => '15', 'vjcomp' => true]);
$after = $doc->saveXML();
pppCheck(str_contains($after, '<future>kept</future>') && PppLinks::forDevice($doc, 'pppoe0')['password'] === 's3cr"t$x'
	&& str_contains($after, '<provider>ISP</provider>') && (str_contains($after, '<vjcomp></vjcomp>') || str_contains($after, '<vjcomp/>')),
	'An edit keeps the password and unknown elements.');
pppCheck(str_contains($after, 'newsyslog') && str_contains($after,
	'<minute>15</minute><hour>3</hour><mday>*</mday><month>*</month><wday>*</wday><who>root</who><command>/var/etc/pppoe_restart_pppoe0</command>'),
	'The custom reset replaces only its own cron item.');
pppCheck(str_contains(PppResetSchedule::render($doc), "15 3 * * *\troot\t/usr/local/sbin/freesense-ppp reset pppoe0"), 'The reset becomes a cron line.');
pppCheck(PppLinks::find($doc, '0')['resetHour'] === '3' && PppLinks::find($doc, '0')['resetMinute'] === '15', 'The custom reset reads back.');

// Remove: refused while assigned, allowed for the unassigned PPTP link.
pppRefused(fn() => PppLinks::remove($doc, $edited['revision'], '0'), 'id');
PppLinks::remove($doc, $edited['revision'], '1');
pppCheck(PppLinks::find($doc, '1') === null && PppLinks::role($doc, 'pppoe0') === 'wan', 'The unassigned link was removed.');

// PPTP configuration needs resolved addresses; the renderer refuses an unresolved peer.
$doc2 = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><opt1><enable/><if>l2tp2</if><ipaddr>l2tp</ipaddr></opt1></interfaces>'
	. '<ppps><ppp><ptpid>2</ptpid><type>l2tp</type><if>l2tp2</if><ports>em3</ports><username>a</username><password>' . base64_encode('b') . '</password>'
	. '<secret>' . base64_encode('tunnel') . '</secret><localip></localip><subnet></subnet><gateway>vpn.example.net</gateway></ppp></ppps></freesense>');
$l2tp = (new PppLink(resolve: static fn(string $host): string => '198.51.100.9'))
	->config($doc2, 'opt1', ['em3' => ['mtu' => 1500, 'inet' => [['address' => '192.0.2.50', 'prefix' => 24]]]])->render();
pppCheck(str_contains($l2tp, 'set l2tp self 192.0.2.50') && str_contains($l2tp, 'set l2tp peer 198.51.100.9') && str_contains($l2tp, 'set l2tp secret "tunnel"')
	&& !str_contains($l2tp, 'route default'), 'The L2TP client uses the port address, the resolved peer and the secret; only WAN takes the default route.');

// Link events record addresses and learned DNS under a test root.
$root = rtrim(sys_get_temp_dir(), '/') . '/ppp-test-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
try {
	$calls = [];
	$runner = static function (array $argv) use (&$calls): \FreeSense\System\CommandOutput { $calls[] = $argv; return new \FreeSense\System\CommandOutput(0, ''); };
	$events = new PppLink(command: $runner, root: $root);
	$events->linkUp($doc, ['pppoe0', 'inet', '100.64.0.2/32', '100.64.0.1', 'user@isp', 'dns1 192.0.2.53', 'dns2 192.0.2.54', '-']);
	pppCheck(file_get_contents($root . '/var/etc/nameserver_pppoe0') === "192.0.2.53\n192.0.2.54\n" && $events->linkState('pppoe0')['remote'] === '100.64.0.1'
		&& in_array(['/sbin/route', '-q', 'change', '192.0.2.53', '100.64.0.1'], $calls, true), 'Link up records the address, the DNS servers and their routes.');
	$events->linkDown($doc, ['pppoe0', 'inet', '100.64.0.2/32', '100.64.0.1', 'user@isp', '-']);
	pppCheck(!is_file($root . '/var/etc/nameserver_pppoe0') && $events->linkState('pppoe0') === null
		&& in_array(['/sbin/pfctl', '-k', '100.64.0.2/32'], $calls, true), 'Link down removes the state and the old address states.');
	try {
		$events->linkUp($doc, ['em1', 'inet', '1.2.3.4', '1.2.3.5', '-']);
		throw new LogicException('An event for a non-PPP device was accepted.');
	} catch (InvalidArgumentException) {
	}
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($root);
}
echo "PPP links: pinned records, editor validation, mpd5 client configuration, reset schedule and link events passed.\n";
