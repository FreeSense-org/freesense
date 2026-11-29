<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* A 1.2 import never produces a more permissive policy than 1.2: what cannot be kept is named, and refused where needed. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function safetyCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
/** The full fixture with the first occurrence of one text replaced, analysed. */
$with = static function (string $search, string $replace, ?string $source = null) use ($full): array {
	$source ??= $full;
	safetyCheck(str_contains($source, $search), "The fixture lacks $search");
	return ConfigurationImporter12::analyse(substr_replace($source, $replace, strpos($source, $search), strlen($search)));
};
$compiled = static fn(array $result): string => SavedCandidate::fromDocument(ConfigurationDocument::parse($result['xml']),
	lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]))->text;
$items = static fn(array $result, string $kind = 'unsupported'): string => implode("\n", $result['report'][$kind]);
$all = static fn(array $result): string => implode("\n", array_merge(...array_values(array_filter($result['report'], is_array(...)))));

// A forward permits by itself only with the 1.2 association "pass". Otherwise it translates and the converted rules decide,
// so whatever restricts the associated rule keeps restricting the forwarded traffic.
$permits = static fn(array $result): bool => str_contains($compiled($result), 'FS_WAN_RDR_');
$result = ConfigurationImporter12::analyse($full);
safetyCheck(!$permits($result) && str_contains($compiled($result), 'rdr on em0 inet proto tcp from any to 198.51.100.2 port 8443 -> 192.168.1.10 port 443'),
	'An associated forward translates and leaves the decision to its rule.');
$mark = '<associated-rule-id><![CDATA[nat_web]]></associated-rule-id>';
foreach (['<tagged>trusted</tagged>', '<tag>web</tag>', '<floating>yes</floating><quick>yes</quick><direction>out</direction>', '<disabled></disabled>'] as $condition) {
	safetyCheck(!$permits($with($mark, $mark . $condition)), "The forward is open although its 1.2 rule had $condition.");
}
$passLines = static fn(array $result): array => array_values(preg_grep('/^pass in .*to 192\.168\.1\.10 port (?:= )?443 /m', explode("\n", $compiled($result))));
safetyCheck($passLines($with($mark, $mark . '<disabled></disabled>')) === [], 'A disabled associated rule passes nothing.');
$tagged = $passLines($with($mark, $mark . '<tagged>trusted</tagged>'));
safetyCheck($tagged !== [] && array_all($tagged, static fn(string $line): bool => str_contains($line, 'trusted') || str_contains($line, 'FS_T_')),
	"The tag condition stays on the rule:\n" . implode("\n", $tagged));

// A policy routed pass rule is never left out, whether its record or the compiled policy refuses it.
foreach (['<ipprotocol>inet6</ipprotocol><gateway>WANGW</gateway>' => 'compiled', '<gateway>WANGW</gateway><tag>bad tag!</tag>' => 'record'] as $extra => $how) {
	$result = $with('<filter>', "<filter><rule><type>pass</type><interface>lan</interface>$extra<source><any/></source><destination><any/></destination><descr>VPN only</descr></rule>");
	safetyCheck(str_contains($items($result, 'required'), 'VPN only') && str_contains($items($result, 'required'), 'another gateway'),
		"A policy routed rule refused by the $how check may be skipped:\n" . $items($result));
}

// A rule that cannot be kept but sets a tag a block tests, or a translation exception, is not left out either.
$producer = '<rule><type>match</type><floating>yes</floating><interface>wan</interface><mystery>1</mystery><tag>deny</tag><source><any/></source><destination><any/></destination><descr>Mark</descr></rule>';
foreach (['<type>block</type><tagged>deny</tagged>' => true, '<type>pass</type><tagged>deny</tagged><nottagged></nottagged>' => true,
	'<type>pass</type><tagged>deny</tagged>' => false, '<type>block</type><tagged>deny</tagged><disabled></disabled>' => false] as $consumer => $needed) {
	$result = $with('<filter>', "<filter>$producer<rule>$consumer<interface>lan</interface><source><any/></source><destination><any/></destination></rule>");
	safetyCheck(str_contains($items($result, 'required'), 'Mark') === $needed, "Tag consumer $consumer:\n" . $all($result));
}
$result = $with('<mode>hybrid</mode>', '<mode>hybrid</mode><rule><interface>wan</interface><nonat></nonat><protocol>etherip</protocol>'
	. '<source><any></any></source><destination><any></any></destination><descr>Keep addresses</descr></rule>');
safetyCheck(str_contains($items($result, 'required'), 'Keep addresses'), "A lost no-NAT exception may be skipped:\n" . $items($result));

// A default gateway choice that cannot be applied never silently becomes Automatic.
foreach (['-' => 'None', 'GONE_GW' => 'GONE_GW'] as $choice => $word) {
	$result = $with('<defaultgw4>WANGW</defaultgw4>', "<defaultgw4>$choice</defaultgw4>");
	safetyCheck(str_contains($items($result, 'required'), $word), "Default gateway $choice:\n" . $all($result));
}
safetyCheck($with('<defaultgw4>WANGW</defaultgw4>', '<defaultgw4>WANGW</defaultgw4><defaultgw6>-</defaultgw6>')['report']['required'] === [],
	'Without any IPv6 gateway "None" changes nothing.');

// Rules on a tab 2.0 does not have are active in 1.2: never reported as without effect, never narrowed.
foreach (['<interface>wireguard</interface>', '<floating>yes</floating><interface>wan,wireguard</interface>'] as $where) {
	$result = $with('<filter>', "<filter><rule><type>block</type>$where<source><any/></source><destination><any/></destination><descr>Tunnel block</descr></rule>");
	safetyCheck(str_contains($items($result, 'required'), 'Tunnel block') && str_contains($items($result, 'required'), 'wireguard'),
		"A block on an unknown tab ($where):\n" . $all($result));
	safetyCheck(!str_contains($compiled($result), 'block drop on em0 from any') && !str_contains($result['xml'], 'Tunnel block'), 'It is not narrowed.');
}

// A description alone does not make a block a package's: the package's own alias has to be there, and it is asked about.
$rule = static fn(string $to): string => "<filter><rule><type>block</type><interface>lan</interface><source><any/></source><destination><address>$to</address></destination><descr>pfB_mine</descr></rule>";
$result = $with('<filter>', $rule('not_there'));
safetyCheck(str_contains($items($result, 'required'), 'pfB_mine'), "A user block named like a package rule was only warned about:\n" . $all($result));
$result = $with('<filter>', $rule('pfB_Top_v4'));
safetyCheck($result['report']['required'] === [] && str_contains($items($result), 'pfB_mine') && str_contains($items($result), 'pfBlockerNG'),
	"A pfBlockerNG rule has to be accepted:\n" . $all($result));

// The WAN's own IPv6 gateway is the built-in one, like the IPv4 one.
$six = str_replace(['<ipaddr>198.51.100.2</ipaddr>', '<defaultgw4>WANGW</defaultgw4>'],
	['<ipaddr>198.51.100.2</ipaddr><ipaddrv6>2001:db8:2::2</ipaddrv6><subnetv6>64</subnetv6><gatewayv6>GW6</gatewayv6>',
	'<gateway_item><interface>wan</interface><gateway>2001:db8:2::1</gateway><name>GW6</name><ipprotocol>inet6</ipprotocol></gateway_item><defaultgw4>WANGW</defaultgw4><defaultgw6>GW6</defaultgw6>'], $full);
$result = ConfigurationImporter12::analyse($six);
safetyCheck(str_contains($result['xml'], '<upstream6>2001:db8:2::1</upstream6>') && !str_contains($result['xml'], '<name>GW6</name>')
	&& $result['report']['required'] === [], "The IPv6 WAN gateway is not mapped to wan6:\n" . $all($result));

$result = $with('<hostname>edge</hostname>', '<hostname>edge</hostname><afterfilterchangeshellcmd>/root/fix.sh</afterfilterchangeshellcmd>');
safetyCheck(str_contains($items($result), 'after filter change'), "A dropped command is not reported:\n" . $all($result));

// A file with absurdly many entries is refused before each one is compiled.
$huge = str_replace('<onetoone>', str_repeat('<rule><interface>wan</interface><protocol>tcp</protocol></rule>', 2000) . '<onetoone>', $full);
try {
	ConfigurationImporter12::analyse($huge);
	throw new LogicException('2000 port forwards were analysed.');
} catch (InvalidArgumentException $error) {
	safetyCheck(str_contains($error->getMessage(), 'nat/rule'), $error->getMessage());
}

// Without the anti-lockout rule, the import must still see that the administrator can get in.
$locked = static function (string $rules) use ($full): bool {
	$source = str_replace(['<protocol>https</protocol>', '<filter>'], ['<protocol>https</protocol><noantilockout></noantilockout>', '<filter>'], $full);
	$source = (string)preg_replace('~<filter>.*</filter>~s', "<filter>$rules</filter>", $source);
	try {
		ConfigurationImporter12::forAppliance($source, true);
		return false;
	} catch (InvalidArgumentException $error) {
		return str_contains($error->getMessage(), 'anti-lockout');
	}
};
$lan = static fn(string $type, string $to, string $from = '<any/>'): string => "<rule><type>$type</type><interface>lan</interface><source>$from</source><destination>$to</destination></rule>";
safetyCheck(!$locked($lan('pass', '<any/>')) && !$locked($lan('pass', '<network>(self)</network>', '<address>192.168.1.50</address>')), 'A permitting rule is enough.');
safetyCheck($locked($lan('pass', '<address>203.0.113.5</address>')), 'A rule to somewhere else does not permit management.');
safetyCheck($locked($lan('block', '<any/>') . $lan('pass', '<any/>')), 'An earlier block of everything leaves no way in.');

// Restrictions of the LAN DHCP server and the resolver are not left out quietly.
$dhcp = static fn(string $extra): array => $with('<dhcpd>
		<lan>', "<dhcpd>\n\t\t<lan>$extra");
foreach (['<mac_deny>nonsense</mac_deny>', '<mac_allow>00:11:22,zz</mac_allow>'] as $filter) {
	safetyCheck(str_contains($items($dhcp($filter), 'required'), 'mac_'), "The MAC filter may be skipped:\n" . $all($dhcp($filter)));
}
safetyCheck($dhcp('<denyunknown>disabled</denyunknown>')['report']['required'] === [], '"Allow all clients" restricts nothing.');
$filtered = $dhcp('<mac_deny>00:11:22</mac_deny><denyunknown>class</denyunknown>');
safetyCheck($filtered['report']['required'] === [] && str_contains($filtered['xml'], '<mac_deny>00:11:22</mac_deny>')
	&& str_contains($filtered['xml'], '<denyunknown>class</denyunknown>'), 'The restrictions are carried over:
' . $all($filtered));
$servers = implode('', array_map(static fn(int $i): string => "<dnsserver>192.0.2.$i</dnsserver>", range(1, 5)));
safetyCheck(str_contains($items($dhcp($servers)), '192.0.2.5'), "A fifth DNS server is dropped silently:\n" . $all($dhcp($servers)));
$custom = static fn(string $options): array => $with('<aliases>', '<unbound><enable></enable><custom_options>' . base64_encode($options) . '</custom_options></unbound><aliases>');
$kept = $custom("server:
access-control: 192.168.2.0/24 refuse
");
safetyCheck($kept['report']['required'] === [] && str_contains($kept['xml'], '<custom_options>'), 'Accepted custom options are carried over.');
safetyCheck(str_contains($items($custom("server:
access-control: 192.168.2.0/24 refuse
include: /tmp/x
"), 'required'), 'Custom options'), 'Refused clients are not skipped.');
safetyCheck($custom("server:
include: /tmp/x
")['report']['required'] === [], 'Other custom options can be left out.');

echo "The import never widens what 1.2 allowed.\n";
