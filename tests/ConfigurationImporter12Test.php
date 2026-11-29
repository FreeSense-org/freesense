<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Config\Import\ImportRefused;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\BootGuard;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\Interfaces\WanLease;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function checkImport(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function refuses(callable $call, string $message): void {
	try {
		$call();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException($message);
}

/** The compiled PF text of an imported document. A DHCP WAN gets a documentation lease. */
function compiled(string $xml): string {
	$lease = static fn(DOMDocument $doc): WanLease => WanLease::observation("lease {\n  interface \"em0\";\n  fixed-address 198.18.0.2;\n"
		. "  option subnet-mask 255.255.255.0;\n  option routers 198.18.0.1;\n  expire 4 2099/01/01 00:00:00;\n}\n",
		'em0', '198.18.0.2', 24, '198.18.0.1', time());
	return SavedCandidate::fromDocument(ConfigurationDocument::parse($xml), observe: $lease,
		lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]))->text;
}

/** The lines the user rules and translations compile into, without their labels, state tags and table digests. */
function userLines(string $text): array {
	$lines = [];
	foreach (explode("\n", $text) as $line) {
		if (str_contains($line, 'label "fs') && !str_contains($line, 'fs12_ingress')) {
			continue;
		}
		if (preg_match('/\A(?:pass|block|nat|rdr|binat|match|no )/', $line) !== 1) {
			continue;
		}
		$line = (string)preg_replace(['/ label "[^"]*"| ridentifier [0-9]+/', '/ (?:tag|tagged) [A-Za-z0-9_]+/', '/ keep state \([a-z-]+\)/'], '', $line);
		$lines[] = $line;
	}
	return $lines;
}

/** Each expected line must occur, in this order. */
function inOrder(array $lines, array $expected, string $message): void {
	$at = -1;
	foreach ($expected as $line) {
		$found = null;
		for ($i = $at + 1; $i < count($lines); $i++) {
			if ($lines[$i] === $line) {
				$found = $i;
				break;
			}
		}
		checkImport($found !== null, "$message: missing or out of order: $line\n" . implode("\n", $lines));
		$at = $found;
	}
}

function table(string $text, array $members): string {
	$list = implode(', ', $members);
	checkImport(preg_match('/table <(fs20a_[0-9a-f]{24})> const \{ ' . preg_quote($list, '/') . ' \}/', $text, $match) === 1, "No table with $list\n$text");
	return $match[1];
}

// The real Development 1.2 factory configuration converts completely.
$factory = file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml');
checkImport(is_string($factory) && $factory !== '', 'The 1.2 fixture is missing.');
$result = ConfigurationImporter12::import($factory);
$doc = ConfigurationDocument::parse($result['xml']);
$xp = new DOMXPath($doc);
checkImport($doc->documentElement->getAttribute('format') === '2.0', 'The imported document is 2.0.');
checkImport($result['report']['version'] === '24.5', 'The 1.2 config version is reported.');
checkImport($result['report']['replaced'] === ['version', 'lastchange'], 'Bookkeeping is replaced, not copied.');
checkImport($result['report']['unsupported'] === [], 'The factory configuration has nothing unsupported.');
checkImport($xp->evaluate('string(/freesense/system/hostname)') === 'FreeSense', 'The host name survives.');
checkImport($xp->evaluate('string(/freesense/interfaces/lan/ipaddr)') === '192.168.1.1', 'The LAN address survives.');
checkImport($xp->evaluate('string(/freesense/interfaces/wan/upstream4)') === 'dhcp', 'The DHCP WAN keeps taking its gateway from the lease.');
checkImport($xp->evaluate('string(/freesense/system/user[name="admin"]/bcrypt-hash)') !== '', 'The administrator hash survives.');
checkImport($xp->evaluate('count(/freesense/filter/rule)') === 0.0 && $xp->evaluate('count(/freesense/firewall/rule)') === 1.0, 'The firewall rule is converted.');
checkImport($xp->evaluate('count(/freesense/version)') === 0.0, 'The 1.2 version element is gone.');
// 1.2 generates `pass in quick on $LAN inet from $LAN__NETWORK to any keep state` for the default rule.
$text = compiled($result['xml']);
inOrder(userLines($text), ['pass in quick on em1 inet from (em1:network) to any'], 'Default LAN rule');
checkImport(!str_contains($text, 'from any to any tag FS_LAN_PASS'), 'The default rule stays limited to the LAN network.');
checkImport(str_contains($text, 'nat on em0 inet from 192.168.1.0/24 to any -> (em0) port 1024:65535'), 'Automatic outbound NAT.');
checkImport(str_contains($text, 'from <bogons>'), 'WAN bogon blocking is kept.');

// A configuration with aliases, floating, group and interface rules and all three kinds of NAT converts completely.
$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$converted = ConfigurationImporter12::import($full);
checkImport($converted['report']['unsupported'] === [], 'Nothing is unsupported: ' . implode(' | ', $converted['report']['unsupported']));
$text = compiled($converted['xml']);
$web = table($text, ['192.168.1.10', '192.168.1.11']);
$inside = table($text, ['192.168.1.0/24', '192.168.1.10', '192.168.1.11', '192.168.2.0/24']);
// What 1.2 filter.inc generates for the same rules, in its order: floating, group, then the interface rules as configured.
inOrder(userLines($text), [
	'block drop log quick on em0 inet proto tcp from any to any port 25',
	'block drop log quick on em1 inet proto tcp from any to any port 25',
	'block drop log quick on em0 inet6 proto tcp from any to any port 25',
	'block drop log quick on em1 inet6 proto tcp from any to any port 25',
	'block drop in quick on em1 inet proto tcp from any to (self) port 8443',
	'block drop in quick on em2 inet proto tcp from any to (self) port 8443',
	'block return in quick on em2 inet from (em2:network) to (em1:network)',
	"pass in quick on em2 inet proto tcp from (em2:network) to ! <$inside>",
	"pass in quick on em2 inet proto udp from (em2:network) to ! <$inside>",
	"pass in quick on em1 inet proto tcp from (em1:network) to <$web> port 80",
	"pass in quick on em1 inet proto tcp from (em1:network) to <$web> port 443",
	"pass in quick on em1 inet proto tcp from (em1:network) to <$web> port 8000:8010",
	'pass in quick on em1 inet proto icmp from (em1:network) to (em1:0) icmp-type 8',
	'pass in quick on em1 inet proto icmp from (em1:network) to (em1:0) icmp-type 3',
	'pass in quick on em0 reply-to (em0 198.51.100.1) inet proto tcp from any to 192.168.1.10 port 443',
	'pass in quick on em1 inet from (em1:network) to any',
	'pass in quick on em1 inet6 from (em1:network) to any',
], 'Rule order and matches');
checkImport(!str_contains($text, '203.0.113.0/24'), 'A disabled rule is not loaded.');
inOrder(userLines($text), [
	'nat on em0 inet proto udp from 192.168.2.0/24 to any port 500 -> (em0) static-port',
	'nat on em0 inet from 192.168.1.0/24 to any -> (em0) port 1024:65535',
	'nat on em0 inet from 192.168.2.0/24 to any -> (em0) port 1024:65535',
	'rdr on em0 inet proto tcp from any to 198.51.100.2 port 8443 -> 192.168.1.10 port 443',
], 'Translations');
checkImport(str_contains($text, 'binat on em0 inet from 192.168.1.20 to any -> 198.51.100.20'), '1:1 mapping');
$stored = StoredPolicy::fromDocument(ConfigurationDocument::parse($converted['xml']))['rules'];
checkImport(count($stored) === 11 && $stored[8]['enabled'] === false, 'Every rule is stored, the disabled one disabled: ' . count($stored));

// Management as in 1.2: the anti-lockout rule on the LAN, no automatic block anywhere, and the WAN stays closed by default.
$webui = static function (string $xml): string {
	$doc = ConfigurationDocument::parse($xml);
	WebUiSettings::setMode($doc, 'enabled');
	return compiled((string)$doc->saveXML());
};
$managed = $webui($converted['xml']);
checkImport(str_contains($managed, 'pass in quick on em1 inet proto tcp from any to 192.168.1.1 port 443 keep state (if-bound)')
	&& str_contains($managed, 'pass in quick on em1 inet proto tcp from any to 192.168.1.1 port 22 keep state (if-bound)'), 'Anti-lockout rule.');
checkImport(!str_contains($managed, 'block drop in quick inet proto tcp from any to 192.168.1.1'), 'No blanket block of the management ports.');
$factoryManaged = $webui($result['xml']);
checkImport(str_contains($factoryManaged, "block drop all\npass quick on lo0 all\n"), 'Default deny first.');
foreach (explode("\n", $factoryManaged) as $line) {
	// On the WAN device only neighbour discovery, ICMPv6 and the DHCP client's own UDP are passed in.
	checkImport(preg_match('/\Apass in\b.* on em0 /', $line) !== 1 || preg_match('/proto (?:ipv6-icmp|udp)\b/', $line) === 1, "WAN is open: $line");
	checkImport(preg_match('/\Apass(?: in)?(?: quick)? (?:inet |inet6 )?(?:all|from any to any)/', $line) !== 1, "Unbound pass: $line");
}
$noLockout = str_replace('<protocol>https</protocol>', '<protocol>https</protocol><noantilockout></noantilockout>', $full);
$disabled = ConfigurationImporter12::forAppliance($noLockout);
checkImport(!str_contains($webui($disabled['xml']), 'from any to 192.168.1.1 port 443'), 'A disabled anti-lockout rule is honoured.');
refuses(fn() => ConfigurationImporter12::forAppliance((string)preg_replace('~<filter>.*</filter>~s', '<filter></filter>', $noLockout)),
	'Without the anti-lockout rule and without a LAN rule nobody could manage the appliance.');

/** The full fixture with one change, analysed. */
$variant = static function (string $search, string $replace) use ($full): array {
	checkImport(str_contains($full, $search), "The fixture lacks $search");
	return ConfigurationImporter12::analyse(substr_replace($full, $replace, strpos($full, $search), strlen($search)));
};
$listed = static function (array $result, string ...$words): void {
	$all = implode("\n", [...$result['report']['unsupported'], ...$result['report']['warnings']]);
	foreach ($words as $word) {
		checkImport(str_contains($all, $word), "Not listed: $word\n$all");
	}
};

// With its schedule the rule keeps it: it is loaded inside the window only (2026-11-30 is a Monday).
$timed = $variant('<descr><![CDATA[Default allow LAN to any rule]]></descr>', '<descr><![CDATA[Office hours]]></descr><sched>office</sched>');
$timed = ConfigurationImporter12::analyse(str_replace('</freesense>', '<schedules><schedule><name>office</name><timerange><position>1</position>'
	. '<hour>8:00-17:00</hour></timerange></schedule></schedules></freesense>', str_replace('<descr><![CDATA[Default allow LAN to any rule]]></descr>',
	'<descr><![CDATA[Office hours]]></descr><sched>office</sched>', $full)));
checkImport($timed['report']['unsupported'] === [] && str_contains($timed['xml'], 'sched="office"') && str_contains($timed['xml'], '<name>office</name>'),
	'The scheduled rule and its schedule are imported: ' . implode(' ', $timed['report']['unsupported']));
foreach (['2026-11-30 12:00 UTC' => true, '2026-11-30 22:00 UTC' => false] as $when => $open) {
	$text = SavedCandidate::fromDocument(ConfigurationDocument::parse($timed['xml']), observe: static fn(DOMDocument $doc): WanLease => WanLease::observation(
		"lease {\n  interface \"em0\";\n  fixed-address 198.18.0.2;\n  option subnet-mask 255.255.255.0;\n  option routers 198.18.0.1;\n"
		. "  expire 4 2099/01/01 00:00:00;\n}\n", 'em0', '198.18.0.2', 24, '198.18.0.1', time()),
		lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]), now: strtotime($when))->text;
	checkImport(str_contains($text, 'descr=Office hours') === $open, "The imported schedule at $when.");
}

// A scheduled rule without its schedule is listed and never becomes an always active rule.
$scheduled = $variant('<descr><![CDATA[Default allow LAN to any rule]]></descr>', '<descr><![CDATA[Office hours]]></descr><sched>office</sched>');
$listed($scheduled, 'Office hours', 'schedule');
checkImport(!str_contains(compiled($scheduled['xml']), 'pass in quick on em1 inet from (em1:network) to any'), 'The scheduled rule is not active.');
// Block rules that cannot be kept are called out.
$blocked = $variant('<log></log>', '<mystery>1</mystery>');
$listed($blocked, 'No SMTP', 'It is a BLOCK rule', 'mystery');
checkImport(!str_contains(compiled($blocked['xml']), 'port 25'), 'Neither address family of a refused rule is imported.');
$listed($variant('<tracker>0100000101</tracker>', '<mystery>1</mystery>'), 'mystery');
// A queue or limiter that does not exist leaves the rule as it is, without shaping, and says so.
$unshaped = $variant('<tracker>0100000101</tracker>', '<defaultqueue>slow</defaultqueue><dnpipe>slow</dnpipe>');
checkImport($unshaped['report']['unsupported'] === [] && str_contains(implode(' ', $unshaped['report']['notes']), 'no longer uses the queue or limiter slow'),
	'Missing shaper names: ' . implode(' | ', $unshaped['report']['notes']));
// Empty option elements, as 1.2 writes them, change nothing.
checkImport($variant('<tracker>0100000101</tracker>', '<os></os><dscp></dscp><sched></sched><gateway></gateway>')['report']['unsupported'] === [], 'Empty options.');
// An alias that cannot be converted is listed, and so is every rule that needs one.
$url = $variant("<type>host</type>
			<address>192.168.1.10 192.168.1.11</address>", "<type>urltable</type>
			<url>ftp://example.org/list</url>");
$listed($url, 'Alias "web_servers"', 'Enter http or https URLs', 'which was not imported');
// Only the association "pass" makes a forward permit by itself; any other forward translates and the rules decide, as in 1.2.
$unpermitted = $variant("<associated-rule-id><![CDATA[nat_web]]></associated-rule-id>\n\t\t\t<descr><![CDATA[Web]]></descr>", '<descr><![CDATA[Web]]></descr>');
checkImport($unpermitted['report']['unsupported'] === [] && str_contains(compiled($unpermitted['xml']), 'rdr on em0')
	&& !str_contains(compiled($unpermitted['xml']), 'FS_WAN_RDR_'), 'The forward translates and permits nothing.');
$passing = $variant("<associated-rule-id><![CDATA[nat_web]]></associated-rule-id>\n\t\t\t<descr><![CDATA[Web]]></descr>",
	"<associated-rule-id>pass</associated-rule-id>\n\t\t\t<descr><![CDATA[Web]]></descr>");
checkImport(str_contains(compiled($passing['xml']), 'FS_WAN_RDR_'), 'A "pass" forward permits what it translates.');
// Whole sections without a counterpart are listed entry by entry.
$extra = $variant('<aliases>', '<vlans><vlan><if>em2</if><tag>10</tag><vlanif>em2.10</vlanif></vlan></vlans>'
	. '<virtualip><vip><mode>carp</mode><subnet>192.168.1.254</subnet></vip></virtualip><schedules><schedule><name>office</name></schedule></schedules>'
	. '<dyndnses><dyndns><host>fw.example.org</host><password>not-in-report</password></dyndns></dyndnses><snmpd><rocommunity>public</rocommunity></snmpd>'
	. '<installedpackages><package><name>pfBlockerNG</name></package></installedpackages><aliases>');
$listed($extra, 'Virtual IP "192.168.1.254"', 'Dynamic DNS client "fw.example.org"', 'Package "pfBlockerNG"');
checkImport(!str_contains(implode(' ', [...$extra['report']['unsupported'], ...$extra['report']['notes']]), 'not-in-report'), 'No secret in the report.');
$listed($variant('<separator></separator>', '<npt><descr>six</descr></npt>'), 'NPt', 'six');
$listed($variant("<defaultgw4>WANGW</defaultgw4>", '<gateway_group><name>failover</name></gateway_group>'), 'Gateway group "failover"');

// Gateways, static routes, gateway groups and policy routing.
$routed = str_replace(['<defaultgw4>WANGW</defaultgw4>', '<aliases>', '<tracker>0100000101</tracker>'], [
	'<gateway_item><interface>wan</interface><gateway>198.51.100.9</gateway><name>BACKUPGW</name><ipprotocol>inet</ipprotocol><weight>1</weight></gateway_item>'
	. '<gateway_group><name>Failover</name><item>WANGW|1|address</item><item>BACKUPGW|2|address</item><trigger>down</trigger></gateway_group><defaultgw4>WANGW</defaultgw4>',
	'<staticroutes><route><network>10.20.0.0/16</network><gateway>BACKUPGW</gateway><descr>Branch</descr></route></staticroutes><aliases>',
	'<gateway>BACKUPGW</gateway>'], $full);
$policy = ConfigurationImporter12::forAppliance($routed);
checkImport($policy['report']['unsupported'] === [], 'Routing converts: ' . implode(' | ', $policy['report']['unsupported']));
$routedDoc = ConfigurationDocument::parse($policy['xml']);
$definitions = StaticRouting::definitions($routedDoc);
checkImport(array_column($definitions['gateways'], 'name') === ['BACKUPGW'] && array_column($definitions['routes'], 'destination') === ['10.20.0.0/16'], 'Gateway and route.');
checkImport(count(GatewayGroups::entries($routedDoc)) === 1, 'Gateway group.');
$stored = array_column(StoredPolicy::fromDocument($routedDoc)['rules'], null, 'description');
checkImport(isset($stored['Default allow LAN to any rule']['gateway']) && $stored['Default allow LAN to any rule']['gateway_unavailable'] === 'fallback', 'The rule keeps its gateway.');
$grouped = ConfigurationImporter12::forAppliance(str_replace('<gateway>BACKUPGW</gateway></rule>', '<gateway>Failover</gateway></rule>', str_replace("<gateway>BACKUPGW</gateway>\n", "<gateway>Failover</gateway>\n", $routed)));
checkImport($grouped['report']['unsupported'] === [], 'Group rule: ' . implode(' | ', $grouped['report']['unsupported']));
// A policy routed rule that cannot keep its gateway is never left out silently.
try {
	ConfigurationImporter12::import(str_replace('<tracker>0100000101</tracker>', '<gateway>MISSING</gateway>', $full), true);
	throw new RuntimeException('A rule with a lost gateway must not be dropped.');
} catch (ImportRefused $refused) {
	checkImport(str_contains(implode(' ', $refused->report['required']), 'another gateway'), 'Lost gateway.');
}
try {
	ConfigurationImporter12::import(str_replace('<aliases>', '<staticroutes><route><network>10.9.0.0/16</network><gateway>Null4</gateway></route></staticroutes><aliases>', $full), true);
	throw new RuntimeException('A discard route must not be dropped.');
} catch (ImportRefused $refused) {
	checkImport(str_contains(implode(' ', $refused->report['required']), 'discards traffic'), 'Null route.');
}

// A block rule can never be left out: the operator has to change it in 1.2.
try {
	ConfigurationImporter12::import(str_replace('<log></log>', '<mystery>1</mystery>', $full), true);
	throw new RuntimeException('A block rule must not be dropped.');
} catch (ImportRefused $refused) {
	checkImport($refused->report['required'] !== [] && str_contains($refused->getMessage(), '1.2 configuration'), 'The refusal says what to change.');
}
// A Captive Portal zone is imported; one that filters an interface the import does not have must be fixed first.
foreach (['<captiveportal><guests><zoneid>2</zoneid><interface>opt9</interface><enable></enable></guests></captiveportal>', '<nat_extra/>'] as $number => $extraSection) {
	$candidate = $variant('<aliases>', $extraSection . '<aliases>');
	checkImport(($candidate['report']['required'] !== []) === ($number === 0), 'Only a portal that would stop filtering must be fixed.');
}
$portal = '<captiveportal><guests><zoneid>2</zoneid><interface>lan</interface><enable></enable><auth_method>authserver</auth_method><auth_server>Local Auth - Local Database</auth_server>'
	. '<page><htmltext>' . base64_encode('<?php echo 1; ?>') . '</htmltext></page><passthrumac><action>block</action><mac>zz</mac></passthrumac>'
	. '<allowedip><ip>198.51.100.1</ip><sn>32</sn><dir>both</dir><descr></descr></allowedip></guests></captiveportal>'
	. '<voucher><guests><charset>abcdef</charset><roll><zone>guests</zone><number>1</number><minutes>5</minutes><count>3</count><used>AA==</used></roll></guests></voucher>';
$candidate = $variant('<aliases>', $portal . '<aliases>');
checkImport(count($candidate['report']['required']) === 1 && str_contains($candidate['report']['required'][0], 'blocked entry'), 'An unusable block entry must be fixed: '
	. implode(' | ', $candidate['report']['required']));
$candidate = $variant('<aliases>', str_replace('<mac>zz</mac>', '<mac>02:00:00:00:00:09</mac>', $portal) . '<aliases>');
checkImport($candidate['report']['required'] === [] && str_contains($candidate['xml'], '<captiveportal><guests><zoneid>2</zoneid>')
	&& str_contains($candidate['xml'], '<used>AA==</used>') && str_contains(implode(' ', $candidate['report']['warnings']), 'PHP'), 'The portal is imported.');
// Installed packages warn and never stop the import.
$packaged = ConfigurationImporter12::import(str_replace('<aliases>', '<installedpackages><package><name>pfBlockerNG</name></package></installedpackages><aliases>', $full));
checkImport($packaged['report']['unsupported'] === [] && str_contains(implode(' ', $packaged['report']['warnings']), 'pfBlockerNG'), 'Packages warn.');
// Leftovers of a long-lived configuration cause no refusal.
$leftovers = '<diag><ipv6nat><ipaddr></ipaddr></ipv6nat></diag><sshdata><sshkeyfile><filename>ssh_host_rsa_key</filename><xmldata>c2VjcmV0</xmldata></sshkeyfile></sshdata>'
	. '<bridges><bridged></bridged></bridges><vlans></vlans><shaper></shaper><dnshaper></dnshaper><virtualip></virtualip><proxyarp></proxyarp><wol></wol>'
	. '<load_balancer><monitor_type><name>ICMP</name><type>icmp</type></monitor_type></load_balancer><snmpd><syslocation></syslocation><rocommunity>public</rocommunity></snmpd>'
	. '<pptpd><mode></mode><redir></redir></pptpd><l7shaper><container></container></l7shaper><ezshaper><step1><numberofconnections>1</numberofconnections></step1></ezshaper>'
	. '<widgets><sequence>system:col1</sequence></widgets><wizardtemp><system><hostname>x</hostname></system></wizardtemp><dyndnses></dyndnses><schedules></schedules>'
	. '<captiveportal></captiveportal><igmpproxy></igmpproxy><dnsmasq><custom_options></custom_options></dnsmasq><rrddata><rrddatafile><filename>a.rrd</filename></rrddatafile></rrddata>'
	. '<theme>x</theme><gres><gre></gre></gres><gifs></gifs><laggs></laggs><ppps></ppps><staticroutes></staticroutes><ifgroups></ifgroups><openvpn></openvpn>';
$old = ConfigurationImporter12::forAppliance(str_replace('</freesense>', $leftovers . '</freesense>', $factory));
checkImport($old['report']['unsupported'] === [], 'Leftovers: ' . implode(' | ', $old['report']['unsupported']));
checkImport(!str_contains(implode(' ', $old['report']['notes']), 'c2VjcmV0'), 'No key material in the report.');

// Large configurations: 600 rules and 200 aliases convert and compile in reasonable time.
$many = '';
for ($n = 0; $n < 600; $n++) {
	$many .= "<rule><type>pass</type><interface>lan</interface><protocol>tcp</protocol><source><network>lan</network></source>"
		. '<destination><address>hosts' . ($n % 200) . '</address><port>' . (1000 + $n) . '</port></destination></rule>';
}
$lists = '';
for ($n = 0; $n < 200; $n++) {
	$lists .= "<alias><name>hosts$n</name><type>host</type><address>192.0.2." . ($n % 200 + 1) . ' 198.51.100.' . ($n % 200 + 1) . '</address></alias>';
}
$large = str_replace(['<filter>', '<staticroutes></staticroutes>'], ['<filter>' . $many, "<aliases>$lists</aliases>"], $factory);
$started = hrtime(true);
$bulk = ConfigurationImporter12::forAppliance($large);
$bulkText = compiled($bulk['xml']);
$seconds = (hrtime(true) - $started) / 1e9;
checkImport($bulk['report']['unsupported'] === [] && substr_count($bulkText, 'pass in quick on em1 inet proto tcp') === 600, 'All rules of a large file.');
checkImport($seconds < 60, "A large import took $seconds seconds.");
fwrite(STDOUT, sprintf("600 rules, 200 aliases: import and compile %.2f s, %d KiB of PF.\n", $seconds, strlen($bulkText) >> 10));

// Refused by default with the report; the operator may continue without the listed items.
$broken = str_replace('<tracker>0100000101</tracker>', '<mystery>1</mystery>', $full);
try {
	ConfigurationImporter12::import($broken);
	throw new RuntimeException('An import with unsupported settings must be refused by default.');
} catch (ImportRefused $refused) {
	checkImport(count($refused->report['unsupported']) === 1, 'The refusal carries the report.');
}
checkImport(ConfigurationImporter12::import($broken, true)['report']['unsupported'] !== [], 'The operator may continue without the listed items.');

// No management access is never accepted, whatever the operator says.
refuses(fn() => ConfigurationImporter12::forAppliance(preg_replace('~<bcrypt-hash>[^<]*</bcrypt-hash>~', '', $full), true), 'No administrator password.');
refuses(fn() => ConfigurationImporter12::forAppliance(str_replace('<ipaddr>192.168.1.1</ipaddr>', '<ipaddr>none</ipaddr>', $full), true), 'No LAN address.');
checkImport(ConfigurationImporter12::forAppliance($full)['report']['unsupported'] === [], 'The full fixture can replace an appliance.');

// The resolver and the DHCP server refuse a section with one unknown element: convert what they know, list the rest.
$services = $variant('<aliases>', '<unbound><enable></enable><active_interface>all</active_interface><outgoing_interface>all</outgoing_interface>'
	. '<port></port><custom_options>' . base64_encode('include: /etc/passwd') . '</custom_options><sslcertref>abc</sslcertref><dnssec></dnssec><forwarding></forwarding><python_order>pre_validator</python_order>'
	. '<hosts><host>nas</host><domain>lab.test</domain><ip>192.168.1.20</ip><descr></descr><aliases></aliases></hosts></unbound><aliases>');
$listed($services, 'Custom options', 'forwarding mode has no fixed DNS server');
$resolver = ResolverSettings::fromDocument(ConfigurationDocument::parse($services['xml']));
checkImport($resolver->enabled && $resolver->listen === ['all'] && $resolver->outgoing === ['all'] && $resolver->dnssec && count($resolver->hosts) > 0, 'The resolver reads the converted section.');
// 1.2 ran without query name minimisation unless its element was there; the import keeps either.
$minimised = static fn(array $result): bool => \FreeSense\Dns\ResolverOptions::snapshot(ConfigurationDocument::parse($result['xml']))['qname-minimisation'];
checkImport(!$minimised($services), 'A 1.2 resolver without the element stays without minimisation.');
checkImport($minimised($variant('<aliases>', '<unbound><enable></enable><qname-minimisation></qname-minimisation></unbound><aliases>')), 'A 1.2 choice is kept.');
$dhcp = $variant("<to>192.168.1.199</to>\n\t\t\t</range>", '<to>192.168.1.199</to></range><ntpserver>192.0.2.5</ntpserver><winsserver></winsserver>'
	. '<staticmap><mac>00:11:22:33:44:55</mac><ipaddr>192.168.1.50</ipaddr><hostname>printer</hostname><descr>Printer</descr></staticmap>');
$lan = ScopeSettings::fromDocument(ConfigurationDocument::parse($dhcp['xml']), 'lan');
checkImport($lan->enabled && count($lan->reservations) === 1 && array_values($lan->reservations)[0]->address === '192.168.1.50', 'The static mapping is converted.');
checkImport($dhcp['report']['unsupported'] === [] && ($lan->options['ntp'] ?? null) === ['192.0.2.5'], 'The NTP option is imported: ' . implode(' | ', $dhcp['report']['unsupported']));

// A custom WebUI port is kept.
checkImport(str_contains($variant('<protocol>https</protocol>', '<protocol>https</protocol><port>8444</port>')['xml'], '<lan_webui><port>8444</port></lan_webui>'), 'WebUI port.');

// The factory policy never replaces an imported one, not even an imported empty one.
$empty = ConfigurationImporter12::import((string)preg_replace('~<filter>.*</filter>~s', '<filter></filter>', $factory))['xml'];
checkImport(str_contains($empty, '<firewall') && str_contains($empty, '<imported_from>1.2</imported_from>'), 'The import is marked.');
$directory = sys_get_temp_dir() . '/fs-import-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$kernel = new TestPacketFilter();
	$service = new PolicyActivation($store, new ActivationJournal($directory), $kernel);
	$store->save($result['xml']);
	$first = $service->apply($service->status()['configured_sha256']);
	// Importing an empty rule set on a fresh install: the factory "LAN to any" rules must not appear.
	$store->save($empty);
	$ensured = (new DefaultPolicy($store, $service))->ensure();
	checkImport($ensured['state'] === 'operator' && StoredPolicy::fromDocument($store->document())['rules'] === [], 'The empty import is not widened: ' . $ensured['message']);
	// The next start after an import builds from the imported rules instead of restoring the policy confirmed before it.
	ImportedConfiguration::keep($directory, $full, $converted['report']);
	ImportedConfiguration::requestRebuild($directory);
	$store->save($converted['xml']);
	$kernel->reset();
	$boot = (new BootGuard($store, new PolicyActivation($store, new ActivationJournal($directory), $kernel), new FallbackFirewall($directory)))->ensure();
	checkImport($boot['state'] === 'rebuilt' && !ImportedConfiguration::rebuildRequested($directory), 'Rebuilt at boot: ' . $boot['message']);
	checkImport($service->status()['active_sha256'] !== $first && $service->status()['active_sha256'] === $service->status()['configured_sha256'], 'The imported policy is active.');
	checkImport(file_get_contents($directory . '/' . ImportedConfiguration::ORIGINAL) === $full, 'The original file is kept.');
	checkImport((fileperms($directory . '/' . ImportedConfiguration::ORIGINAL) & 0777) === 0600, 'The original is private.');
} finally {
	foreach (glob($directory . '/{,.}[!.]*', GLOB_BRACE) ?: [] as $file) unlink($file);
	rmdir($directory);
}

// Refusals: not 1.2, already 2.0, wrong root, DOCTYPE, empty, nothing to import.
refuses(fn() => ConfigurationImporter12::import($converted['xml']), 'A 2.0 document must not be imported again.');
refuses(fn() => ConfigurationImporter12::import('<opnsense><system/></opnsense>'), 'The root must be freesense or pfsense.');
refuses(fn() => ConfigurationImporter12::import('<!DOCTYPE x><freesense><system><a/></system></freesense>'), 'A DOCTYPE is refused.');
refuses(fn() => ConfigurationImporter12::import(''), 'An empty file is refused.');
refuses(fn() => ConfigurationImporter12::import('<freesense format="9.9"><system><a/></system></freesense>'), 'An unknown format is refused.');
// The unreleased 1.3 lab format is foreign now: neither the store nor the importer takes it, and no shim converts it.
$old = str_replace('format="2.0"', 'format="1.3"', $converted['xml']);
refuses(fn() => ConfigurationDocument::parse($old), 'A 1.3 document is not loaded.');
refuses(fn() => ConfigurationImporter12::import($old), 'A 1.3 document is not imported.');
refuses(fn() => ConfigurationImporter12::import('<freesense><version>24.5</version><vlans><a/></vlans></freesense>'), 'A file with no readable section is refused.');
echo "Development 1.2 import: factory and full firewall conversion, rule order, NAT, listed losses, refusal, acceptance and management checks passed.\n";
