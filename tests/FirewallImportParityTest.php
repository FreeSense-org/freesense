<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * 1.2 firewall and NAT settings that used to refuse an import or switch an entry off: advanced rule options, translation only
 * port forwards (other interfaces, destinations, exceptions, DMZ targets, a dynamic WAN) and outbound translation addresses.
 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Http\Firewall\PortForwardForm;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Network\Interfaces\WanLease;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function parityCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$compile = static function (string $xml): SavedCandidate {
	$lease = static fn(DOMDocument $doc): WanLease => WanLease::observation("lease {\n  interface \"em0\";\n  fixed-address 198.18.0.2;\n"
		. "  option subnet-mask 255.255.255.0;\n  option routers 198.18.0.1;\n  expire 4 2099/01/01 00:00:00;\n}\n",
		'em0', '198.18.0.2', 24, '198.18.0.1', time());
	return SavedCandidate::fromDocument(ConfigurationDocument::parse($xml), observe: $lease,
		lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.80'], 6 => []]));
};
/** Compiled lines without labels and trackers. */
$lines = static fn(SavedCandidate $candidate): array => array_map(
	static fn(string $line): string => (string)preg_replace('/ label "[^"]*"| ridentifier [0-9]+/', '', $line), explode("\n", $candidate->text));
$has = static function (array $lines, string $line): void {
	parityCheck(in_array($line, $lines, true), "Missing: $line\n" . implode("\n", $lines));
};
$replay = static function (SavedCandidate $candidate): void {
	$again = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $candidate->input());
	parityCheck($again->text === $candidate->text, 'The journaled input rebuilds the same ruleset.');
};

// ---- Advanced rule options ----------------------------------------------------------------------------------------------
$rule = static fn(string $type, string $extra, string $protocol = 'tcp', string $descr = 'x'): string => "<rule><type>$type</type><interface>lan</interface>"
	. "<ipprotocol>inet</ipprotocol><protocol>$protocol</protocol><source><network>lan</network></source><destination><address>203.0.113.5</address></destination>$extra"
	. "<descr>$descr</descr></rule>";
$rules = $rule('pass', '<os>Linux</os><tcpflags1>syn</tcpflags1><tcpflags2>syn,ack</tcpflags2><dscp>ef</dscp><vlanprio>ca</vlanprio><vlanprioset>vo</vlanprioset>')
	. $rule('pass', '<allowopts></allowopts><disablereplyto></disablereplyto><nopfsync></nopfsync><statetype>sloppy state</statetype>', 'udp')
	. $rule('pass', '<max>100</max><max-src-nodes>10</max-src-nodes><max-src-states>5</max-src-states><statetimeout>900</statetimeout>', 'tcp/udp')
	. $rule('pass', '<tcpflags_any></tcpflags_any>')
	. $rule('pass', '', 'pfsync') . $rule('pass', '', 'carp')
	// 1.2 ignores these on a block rule: it stays the same block and is not a reason to refuse.
	. $rule('block', '<max-src-states>5</max-src-states><statetype>none</statetype><disablereplyto></disablereplyto><nopfsync></nopfsync>'
		. '<allowopts></allowopts><defaultqueue>q</defaultqueue><max-src-conn>3</max-src-conn><os>Windows</os>');
$result = ConfigurationImporter12::import(str_replace('<filter>', '<filter>' . $rules, $full));
parityCheck($result['report']['unsupported'] === [], 'The options convert: ' . implode(' | ', $result['report']['unsupported']));
$candidate = $compile($result['xml']);
$text = $lines($candidate);
$from = 'from (em1:network)';
$to = 'to 203.0.113.5';
$has($text, "pass in quick on em1 inet proto tcp $from os \"Linux\" $to tos ef prio 3 set prio 5 flags S/SA tag FS_LAN_PASS keep state (if-bound)");
$has($text, "pass in quick on em1 inet proto udp $from $to allow-opts tag FS_LAN_PASS keep state (if-bound, sloppy, no-sync)");
$has($text, "pass in quick on em1 inet proto tcp $from $to tag FS_LAN_PASS keep state (if-bound, source-track rule, max 100, max-src-nodes 10, max-src-states 5, tcp.established 900)");
$has($text, "pass in quick on em1 inet proto udp $from $to tag FS_LAN_PASS keep state (if-bound, source-track rule, max 100, max-src-nodes 10, max-src-states 5, udp.multiple 900)");
$has($text, "pass in quick on em1 inet proto tcp $from $to flags any tag FS_LAN_PASS keep state (if-bound)");
$has($text, "pass in quick on em1 inet proto pfsync $from $to tag FS_LAN_PASS keep state (if-bound)");
$has($text, "pass in quick on em1 inet proto carp $from $to tag FS_LAN_PASS keep state (if-bound)");
$has($text, "block drop in quick on em1 inet proto tcp $from os \"Windows\" $to");
// The way out (not quick here: the fixture has floating rules) repeats what the admitted packets need.
$has($text, 'pass out inet all allow-opts flags any tagged FS_LAN_PASS keep state (if-bound, sloppy, no-sync)');
$replay($candidate);
$stored = StoredPolicy::fromDocument(ConfigurationDocument::parse($result['xml']))['rules'];
parityCheck($stored[0]['os'] === 'Linux' && $stored[0]['vlan_prio'] === 3 && $stored[2]['max_src_states'] === 5 && $stored[1]['no_sync'] === true,
	'The options are stored with the rule.');
foreach ([['action' => 'block', 'state_type' => 'sloppy'], ['action' => 'pass', 'os' => 'Linux" from any', 'protocol' => 'tcp'], ['action' => 'pass', 'os' => 'Linux'],
	['action' => 'pass', 'dscp' => "ef\npass quick all"], ['action' => 'pass', 'tcp_flags' => 'S/SA keep state', 'protocol' => 'tcp'],
	['action' => 'pass', 'max_states' => 0], ['action' => 'pass', 'state_type' => 'synproxy', 'protocol' => 'udp']] as $bad) {
	try {
		PolicyRule::fromRecord($bad + ['source' => 'any', 'destination' => 'any'], 1);
		throw new LogicException('Accepted: ' . json_encode($bad));
	} catch (InvalidArgumentException) {
	}
}
// Options 2.0 does not have still keep a block out of reach of "continue without".
$result = ConfigurationImporter12::analyse(str_replace('<filter>', '<filter>' . $rule('block', '<nat>x</nat>', 'tcp', 'NAT64 block'), $full));
parityCheck(str_contains(implode(' ', $result['report']['required']), 'NAT64 block'), 'An unconvertible block is required.');

// The state options of 1.2: connection limits and rate, state types, state policy and "No XMLRPC Sync"; separators of the tab.
$separator = '<separator><lan><sep0><row>fr2</row><text>Servers</text><color>bg-warning</color><if>lan</if></sep0></lan></separator>';
$result = ConfigurationImporter12::import(str_replace('<filter>', '<filter>' . $rule('pass', '<statetype>synproxy state</statetype>', 'tcp', 'Proxied')
	. $rule('pass', '<max-src-conn>4</max-src-conn><max-src-conn-rate>3</max-src-conn-rate><max-src-conn-rates>10</max-src-conn-rates><statepolicy>floating</statepolicy>', 'tcp/udp', 'Rated')
	. $rule('pass', '<statetype>none</statetype><max>9</max><nosync></nosync>', 'udp', 'Stateless')
	. $rule('pass', '<statetype>modulate state</statetype>', 'tcp', 'Modulated')
	. $rule('match', '<vlanprioset>vo</vlanprioset>', 'tcp', 'Marked') . $separator, $full));
parityCheck($result['report']['unsupported'] === [], 'The state options convert: ' . implode(' | ', $result['report']['unsupported']));
$text = $lines($compile($result['xml']));
$has($text, 'block drop in quick from <virusprot> to any');
$has($text, "pass in quick on em1 inet proto tcp $from $to tag FS_LAN_PASS synproxy state (floating)");
$stored = array_column(StoredPolicy::fromDocument(ConfigurationDocument::parse($result['xml']))['rules'], null, 'description');
parityCheck($stored['Proxied']['state_type'] === 'synproxy' && $stored['Rated']['max_src_conn'] === 4 && $stored['Rated']['max_src_conn_rate_seconds'] === 10
	&& $stored['Rated']['state_policy'] === 'floating' && $stored['Stateless']['state_type'] === 'none' && !isset($stored['Stateless']['max_states'])
	&& $stored['Stateless']['no_config_sync'] === true && $stored['Modulated']['state_type'] === 'modulate' && $stored['Marked']['action'] === 'match', 'Stored state options.');
parityCheck(preg_match('~<rule_separators><separator><id>[0-9a-f]{32}</id><tab>lan</tab><color>warning</color><text>Servers</text><position>2</position></separator></rule_separators>~',
	$result['xml']) === 1, 'The separator keeps its place.');

// ---- Port forwards --------------------------------------------------------------------------------------------------------
$forward = static fn(string $body): string => "<rule><ipprotocol>inet</ipprotocol>$body</rule>";
$dns = $forward('<interface>lan</interface><protocol>udp</protocol><source><any></any></source><destination><network>lanip</network><not></not><port>53</port></destination>'
	. '<target>127.0.0.1</target><local-port>53</local-port><descr>Redirect DNS</descr>');
$exception = $forward('<nordr></nordr><protocol>tcp</protocol><source><address>203.0.113.9</address></source><destination><network>wanip</network><port>8443</port></destination>');
$dmz = $forward('<protocol>tcp</protocol><source><network>opt1</network><not></not></source><destination><network>wanip</network><port>8080</port></destination>'
	. '<target>192.168.2.20</target><local-port>80</local-port><natreflection>purenat</natreflection>');
$source = str_replace('</outbound>', '</outbound>' . $exception . $dns . $dmz, $full);
$result = ConfigurationImporter12::import($source);
parityCheck($result['report']['unsupported'] === [], 'The forwards convert: ' . implode(' | ', $result['report']['unsupported']));
$candidate = $compile($result['xml']);
$text = $lines($candidate);
$has($text, 'no rdr on em0 inet proto tcp from 203.0.113.9 to 198.51.100.2 port 8443');
$has($text, 'rdr on em1 inet proto udp from any to ! (em1:0) port 53 -> 127.0.0.1 port 53');
$has($text, 'rdr on em0 inet proto tcp from ! (em2:network) to 198.51.100.2 port 8080 -> 192.168.2.20 port 80');
// The forward's own reflection choice applies although the system default is off.
$has($text, 'rdr on em1 inet proto tcp from ! (em2:network) to 198.51.100.2 port 8080 -> 192.168.2.20 port 80');
parityCheck(array_search('no rdr on em0 inet proto tcp from 203.0.113.9 to 198.51.100.2 port 8443', $text, true)
	< array_search('rdr on em0 inet proto tcp from any to 198.51.100.2 port 8443 -> 192.168.1.10 port 443', $text, true), 'The exception comes first, as in 1.2.');
parityCheck(!str_contains($candidate->text, 'FS_WAN_RDR_'), 'None of them permits anything by itself.');
$replay($candidate);

// A dynamic WAN: the translation follows the interface address, for both associations.
$dynamic = str_replace(['<ipaddr>198.51.100.2</ipaddr>', '<subnet>24</subnet>
			<gateway>WANGW</gateway>', '<external>198.51.100.20</external>'], ['<ipaddr>dhcp</ipaddr>', '', '<external></external>'], $full);
$dynamic = (string)preg_replace(['~<onetoone>.*?</onetoone>~s', '~<gateways>.*?</gateways>~s'], '', $dynamic);
foreach (['<associated-rule-id><![CDATA[nat_web]]></associated-rule-id>' => false, '<associated-rule-id>pass</associated-rule-id>' => true] as $association => $permits) {
	$variant = str_replace("<associated-rule-id><![CDATA[nat_web]]></associated-rule-id>\n\t\t\t<descr><![CDATA[Web]]></descr>", "$association<descr>Web</descr>", $dynamic);
	$result = ConfigurationImporter12::analyse($variant);
	parityCheck(!str_contains(implode(' ', $result['report']['unsupported']), 'Port forward'), 'A DHCP WAN forwards: ' . implode(' | ', $result['report']['unsupported']));
	$candidate = $compile($result['xml']);
	parityCheck(preg_match('/^rdr on em0 inet proto tcp from any to \(em0:0\) port 8443 (?:tag FS_WAN_RDR_[0-9a-f]{20} )?-> 192\.168\.1\.10 port 443$/m', $candidate->text) === 1,
		"The redirect follows the WAN address:\n" . $candidate->text);
	parityCheck(str_contains($candidate->text, 'FS_WAN_RDR_') === $permits, 'Only "pass" permits.');
	$replay($candidate);
}

// ---- Outbound NAT -----------------------------------------------------------------------------------------------------------
$mapping = '<rule><interface>wan</interface><source><network>192.168.1.0/24</network></source><destination><network>10.0.0.0/8</network><not></not></destination>'
	. '<target>198.51.100.30</target><descr>Second address</descr></rule>';
$result = ConfigurationImporter12::import(str_replace('<mode>hybrid</mode>', '<mode>hybrid</mode>' . $mapping, $full));
parityCheck($result['report']['unsupported'] === [], 'The mapping converts: ' . implode(' | ', $result['report']['unsupported']));
$has($lines($compile($result['xml'])), 'nat on em0 inet from 192.168.1.0/24 to ! 10.0.0.0/8 -> 198.51.100.30 port 1024:65535');
$result = ConfigurationImporter12::analyse(str_replace('<mode>hybrid</mode>', '<mode>hybrid</mode>'
	. str_replace('<target>198.51.100.30</target>', '<target>other-subnet</target><targetip>198.51.100.32</targetip><targetip_subnet>28</targetip_subnet>', $mapping), $full));
parityCheck($result['report']['unsupported'] === [], 'The pool converts: ' . implode(' | ', $result['report']['unsupported']));
$has($lines($compile($result['xml'])), 'nat on em0 inet from 192.168.1.0/24 to ! 10.0.0.0/8 -> 198.51.100.32/28 port 1024:65535');

// ---- The page command -------------------------------------------------------------------------------------------------------
$directory = sys_get_temp_dir() . '/fs20-parity-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save(ConfigurationImporter12::import($full)['xml']);
	$submit = static function (PortForwardForm $form, array $values) use ($store): array {
		$schema = $form->schema($store->document());
		$decoded = FormInput::read(['CONTENT_TYPE' => 'application/json'], $schema, json_encode($values, JSON_THROW_ON_ERROR));
		return $form->execute($store, $decoded, static fn() => null);
	};
	$revision = static fn(): string => PortForwards::draft($store->document())['revision'];
	$values = ['enabled' => true, 'protocol' => 'udp', 'filter' => 'rules', 'interface' => 'lan', 'destination' => 'address:lan', 'destination_not' => true,
		'public_vip' => 'primary', 'public_port' => 123, 'target' => '127.0.0.1', 'target_port' => 123, 'no_redirect' => false, 'reflection' => 'default'];
	$id = $submit(PortForwardForm::Create, ['revision' => $revision()] + $values)['id'];
	$saved = array_column(PortForwards::draft($store->document())['forwards'], null, 'id')[$id];
	parityCheck($saved['filter'] === 'rules' && $saved['interface'] === 'lan' && $saved['destination_not'] === true && !isset($saved['reflection']), 'Saved choices.');
	// A client that does not send the association keeps it: the forward must not start permitting on its own.
	$submit(PortForwardForm::Edit, ['revision' => $revision(), 'id' => $id, 'enabled' => true, 'protocol' => 'udp', 'public_port' => 123,
		'target' => '127.0.0.1', 'target_port' => 124]);
	$saved = array_column(PortForwards::draft($store->document())['forwards'], null, 'id')[$id];
	parityCheck($saved['filter'] === 'rules' && $saved['destination'] === 'address:lan' && $saved['target_port'] === 124, 'The association survives.');
	foreach ([['filter' => 'permit', 'destination' => 'any'], ['target' => ''], ['no_redirect' => true]] as $bad) {
		try {
			$submit(PortForwardForm::Create, array_merge(['revision' => $revision(), 'public_port' => 200, 'target_port' => 200], array_diff_key($values, ['public_port' => 1, 'target_port' => 1]), $bad));
			throw new LogicException('Accepted: ' . json_encode($bad));
		} catch (FormError $error) {
			parityCheck($error->status === 422, 'Field refusal.');
		}
	}
} finally {
	foreach (glob($directory . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	@rmdir($directory);
}

echo "1.2 advanced rule options, port forward variants and outbound translation addresses convert and compile.\n";
