<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* DNS Resolver "Network Interfaces" and "Outgoing Network Interfaces" (pinned unbound.inc) and the matching access control. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ImportRefused;
use FreeSense\Dns\ResolverConfig;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Http\Dns\ResolverServiceForm;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function listenCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$links = '<interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet><upstream4>203.0.113.1</upstream4></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<opt1><enable/><if>em2</if><descr>GUEST</descr><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1>'
	. '<opt2><enable/><if>em3</if><ipaddr>192.0.2.129</ipaddr><subnet>25</subnet></opt2></interfaces>'
	. '<virtualip><vip><mode>ipalias</mode><interface>opt1</interface><uniqid>64aa0000abcde</uniqid><type>single</type><subnet_bits>24</subnet_bits>'
	. '<subnet>198.51.100.9</subnet></vip></virtualip>';
$snapshot = IfconfigFixture::snapshot("em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 203.0.113.2/24\n"
	. "em1: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n"
	. "em2: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 198.51.100.1/24\n\tinet 198.51.100.9/24\n");
$parse = static fn(string $unbound): DOMDocument => ConfigurationDocument::parse('<freesense format="2.0">' . $links . "<unbound><enable/>$unbound</unbound></freesense>");
$render = static fn(string $unbound): string => ResolverConfig::fromDocument($parse($unbound), $snapshot)->render('/var/run/freesense-resolver');
$has = static fn(string $text, string $line): bool => str_contains($text, "  $line\n");

// Selected interfaces and virtual IPs only; a selected interface that is down contributes nothing.
$text = $render('<active_interface>opt1,opt2,_vip64aa0000abcde</active_interface>');
listenCheck($has($text, 'interface: 127.0.0.1') && $has($text, 'interface: 198.51.100.1') && $has($text, 'interface: 198.51.100.9'), $text);
foreach (['192.0.2.1', '192.0.2.129', '203.0.113.2'] as $other) {
	listenCheck(!$has($text, "interface: $other"), "Listening on an unselected or down interface: $other");
}
// Access control: every internal network (as 1.2), never the WAN; everything else refused.
listenCheck($has($text, 'access-control: 198.51.100.0/24 allow') && $has($text, 'access-control: 192.0.2.0/24 allow')
	&& $has($text, 'access-control: 0.0.0.0/0 refuse') && !str_contains($text, '203.0.113.0/24'), $text);
// The loopback default allows nothing else.
$local = $render('');
listenCheck(!str_contains($local, '192.0.2.0/24') && !str_contains($local, 'interface-automatic') && !str_contains($local, 'outgoing-interface'), $local);
// Choosing the WAN listens there, and still refuses its clients.
$wan = $render('<active_interface>wan</active_interface>');
listenCheck($has($wan, 'interface: 203.0.113.2') && !str_contains($wan, '203.0.113.0/24') && $has($wan, 'access-control: 0.0.0.0/0 refuse'), $wan);
// "All" is Unbound's automatic interface binding.
$all = $render('<active_interface>all</active_interface>');
listenCheck($has($all, 'interface-automatic: yes') && preg_match('/^  interface: /m', $all) === 0 && !str_contains($all, '203.0.113.0/24'), $all);
// An explicit access list still applies over the automatic networks.
$acl = $render('<active_interface>opt1</active_interface><acls><id>' . str_repeat('a', 32) . '</id><name>Guests</name><action>refuse</action><description/>'
	. '<row><network>198.51.100.0/24</network><description/></row></acls>');
listenCheck($has($acl, 'access-control: 198.51.100.0/24 refuse') && !$has($acl, 'access-control: 198.51.100.0/24 allow'), $acl);

// Outgoing interfaces select source addresses; strict binding refuses recursion when none of them is there.
$out = $render('<outgoing_interface>opt1</outgoing_interface>');
listenCheck($has($out, 'outgoing-interface: 198.51.100.1') && !str_contains($out, 'local-zone: "."'), $out);
$gone = $render('<outgoing_interface>opt2</outgoing_interface>');
listenCheck(!str_contains($gone, 'outgoing-interface') && !str_contains($gone, 'local-zone: "."'), $gone);
$strict = $render('<outgoing_interface>opt2</outgoing_interface><strictout/>');
listenCheck($has($strict, 'local-zone: "." refuse'), $strict);

// Choices, listensOn and the saved elements.
$choices = ResolverInterfaces::choices($parse(''));
listenCheck(array_key_first($choices) === 'all' && array_key_last($choices) === 'lo0' && $choices['opt1'] === 'GUEST'
	&& isset($choices['_llocopt1'], $choices['_vip64aa0000abcde'], $choices['wan']), implode(',', array_keys($choices)));
$doc = $parse('<active_interface>lan,lo0</active_interface>');
$before = ResolverSettings::fromDocument($doc);
listenCheck($before->listensOn('lan') && !$before->listensOn('opt1'), 'listensOn');
$saved = ResolverSettings::replaceService($doc, $before->serviceSettings()['revision'], true, ['opt1', 'lan'], outgoing: ['wan'], strictout: true);
listenCheck($saved['interfaces'] === ['opt1', 'lan'] && $saved['outgoing'] === ['wan'] && $saved['strictout'] === true
	&& str_contains($doc->saveXML(), '<active_interface>opt1,lan</active_interface><outgoing_interface>wan</outgoing_interface>'), $doc->saveXML());
foreach ([[[], ['all'], 'interfaces'], [['lan'], [], 'outgoing'], [['em0'], ['all'], 'interfaces']] as [$listen, $outgoing, $field]) {
	try {
		ResolverSettings::replaceService($doc, $saved['revision'], true, $listen, outgoing: $outgoing);
		throw new LogicException('Accepted an empty or unknown selection.');
	} catch (InvalidField $error) {
		listenCheck($error->field === $field, $error->field);
	}
}
$schema = (new ResolverServiceForm())->schema($doc);
listenCheck(in_array('_vip64aa0000abcde', $schema['fields']['interfaces']['items']['choices'], true) && $schema['fields']['interfaces']['minItems'] === 1
	&& $schema['choiceLabels']['outgoing']['all'] === 'All', 'The form offers the pinned choices.');

// 1.2 import: never more listeners than before, and queries do not start leaving elsewhere.
$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$import = static fn(string $unbound): array => ConfigurationImporter12::analyse(str_replace('<aliases>', "<unbound><enable/>$unbound</unbound><aliases>",
	(string)preg_replace('~<unbound>.*</unbound>~s', '', $full)));
$read = static fn(array $result): ResolverSettings => ResolverSettings::fromDocument(ConfigurationDocument::parse($result['xml']));
listenCheck($read($import(''))->listen === ['all'], 'Nothing selected meant all in 1.2.');
$some = $import('<active_interface>opt1,lo0</active_interface><outgoing_interface>wan</outgoing_interface><strictout/>');
listenCheck($read($some)->listen === ['opt1', 'lo0'] && $read($some)->outgoing === ['wan'] && $read($some)->strictOutgoing
	&& $some['report']['unsupported'] === [], implode(' | ', $some['report']['unsupported']));
$unknown = $import('<active_interface>ovpns1</active_interface>');
listenCheck($read($unknown)->listen === ['lo0'] && str_contains(implode(' ', $unknown['report']['unsupported']), 'does not answer on'),
	'An unknown listener must not widen the selection.');
$leak = $import('<outgoing_interface>ovpnc1</outgoing_interface>');
listenCheck(str_contains(implode(' ', $leak['report']['required']), 'queries left only through'), 'A lost outgoing restriction is never left out.');
$partial = $import('<outgoing_interface>ovpnc1,wan</outgoing_interface>');
listenCheck($read($partial)->outgoing === ['wan'] && $partial['report']['required'] === [], implode(' | ', $partial['report']['required']));

$acls = $import('<acls><aclid>1</aclid><aclname>Guests</aclname><aclaction>refuse nonlocal</aclaction><description/>'
	. '<row><acl_network>192.0.2.77</acl_network><mask>24</mask><description>g</description></row></acls>');
listenCheck($read($acls)->accessRules === ['192.0.2.0/24' => 'refuse_non_local'] && $acls['report']['unsupported'] === [],
	'1.2 access lists are converted: ' . implode(' | ', $acls['report']['unsupported']));
$bad = $import('<acls><aclid>1</aclid><aclname>Bad</aclname><aclaction>deny</aclaction><row><acl_network>nonsense</acl_network><mask>24</mask></row></acls>');
listenCheck(str_contains(implode(' ', $bad['report']['required']), 'access list "Bad"'), 'A block that cannot be converted is never left out.');

echo "Resolver listening and outgoing interfaces, access control, form and 1.2 import passed.\n";
