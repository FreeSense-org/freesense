<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\PfOptions\PfOptions;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Network\Interfaces\Dhcp4ClientConfig;
use FreeSense\Network\Interfaces\Dhcp4ClientSettings;
use FreeSense\Network\Interfaces\InterfaceAddresses;
use FreeSense\Network\Interfaces\LinkSettings;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function linkCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function linkDoc(string $interfaces, string $more = ''): DOMDocument {
	$doc = new DOMDocument();
	$doc->loadXML("<freesense><interfaces>$interfaces</interfaces>$more</freesense>");
	return $doc;
}
function refused(Closure $action, string $field): void {
	try {
		$action();
	} catch (InvalidField $error) {
		linkCheck($error->field === $field, "Expected $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("$field was accepted.");
}

// An interface without any client setting keeps the stock client defaults.
$plain = linkDoc('<wan><enable/><if>vtnet0</if><ipaddr>dhcp</ipaddr></wan>');
linkCheck(Dhcp4ClientConfig::render($plain, 'wan', 'vtnet0') === null, 'No file for a plain DHCP interface.');

// Basic settings: pinned timings, identifier and hostname, rejected servers and the alias.
$basic = linkDoc('<wan><enable/><if>vtnet0</if><ipaddr>dhcp</ipaddr><dhcphostname>fw1</dhcphostname><dhcprejectfrom>192.0.2.1, 192.0.2.2</dhcprejectfrom>'
	. '<alias-address>198.51.100.9</alias-address><alias-subnet>24</alias-subnet></wan>');
$text = (string)Dhcp4ClientConfig::render($basic, 'wan', 'vtnet0');
foreach (['interface "vtnet0" {', 'supersede interface-mtu 0;', 'timeout 60;', 'send dhcp-client-identifier "fw1";', 'send host-name "fw1";',
	'reject 192.0.2.1, 192.0.2.2;', 'fixed-address 198.51.100.9;', 'option subnet-mask 255.255.255.0;'] as $line) {
	linkCheck(str_contains($text, $line), "Missing $line in:\n$text");
}

// Advanced: only the filled timings, send/request/require/modifiers, substitutions; no client identifier.
$advanced = linkDoc('<wan><enable/><if>vtnet0</if><ipaddr>dhcp</ipaddr><adv_dhcp_config_advanced>yes</adv_dhcp_config_advanced><dhcphostname>fw1</dhcphostname>'
	. '<adv_dhcp_pt_retry>30</adv_dhcp_pt_retry><adv_dhcp_send_options>dhcp-client-identifier "{mac_addr_asciiU-}", vendor-class-identifier "a,b"</adv_dhcp_send_options>'
	. '<adv_dhcp_request_options>subnet-mask, routers</adv_dhcp_request_options><adv_dhcp_required_options>routers</adv_dhcp_required_options>'
	. '<adv_dhcp_option_modifiers>supersede domain-name "example.org"</adv_dhcp_option_modifiers></wan>');
$text = (string)Dhcp4ClientConfig::render($advanced, 'wan', 'vtnet0', 'aa:bb:cc:00:11:22');
foreach (['retry 30;', 'send host-name "fw1";', 'send dhcp-client-identifier "AA-BB-CC-00-11-22";', 'send vendor-class-identifier "a,b";',
	'request subnet-mask, routers;', 'require routers;', 'supersede domain-name "example.org";'] as $line) {
	linkCheck(str_contains($text, $line), "Missing $line in:\n$text");
}
linkCheck(!str_contains($text, 'timeout 60') && !str_contains($text, 'client-identifier "fw1"'), 'Advanced replaces the basic lines.');

// A saved value that could add a statement is never written.
$hostile = linkDoc('<wan><enable/><if>vtnet0</if><ipaddr>dhcp</ipaddr><adv_dhcp_config_advanced>yes</adv_dhcp_config_advanced>'
	. '<adv_dhcp_request_options>routers; script "/tmp/x"</adv_dhcp_request_options><adv_dhcp_option_modifiers>script "/tmp/x"</adv_dhcp_option_modifiers></wan>');
linkCheck(!str_contains((string)Dhcp4ClientConfig::render($hostile, 'wan', 'vtnet0'), 'script'), 'No injected script.');
foreach (['dhcphostname' => 'a"b', 'adv_dhcp_send_options' => 'x; y', 'adv_dhcp_option_modifiers' => 'script "/tmp/x"', 'dhcprejectfrom' => 'nope',
	'alias-address' => '2001:db8::1', 'adv_dhcp_config_file_override_path' => '/etc/../x', 'adv_dhcp_pt_retry' => '1;'] as $field => $value) {
	refused(static fn() => Dhcp4ClientSettings::save(linkDoc('<wan/>')->getElementsByTagName('wan')->item(0), [$field => $value]), $field);
}
linkCheck(Dhcp4ClientSettings::withoutAlias($basic, 'wan', [['address' => '203.0.113.5'], ['address' => '198.51.100.9']]) === [['address' => '203.0.113.5']],
	'The alias is not the lease address.');

// Link settings: validation, VLAN limits and the media list of the adapter.
$media = static fn(array $argv): CommandOutput => new CommandOutput(0, "vtnet0: flags=1\n\tsupported media:\n\t\tmedia autoselect\n\t\tmedia 1000baseT mediaopt full-duplex\n");
$links = new LinkSettings($media);
linkCheck($links->media('vtnet0') === ['autoselect', '1000baseT full-duplex'], 'Media choices: ' . implode('|', $links->media('vtnet0')));
$doc = linkDoc('<wan><enable/><if>vtnet0</if></wan><opt1><enable/><if>vtnet0.10</if></opt1>');
$wan = $doc->getElementsByTagName('wan')->item(0);
$opt = $doc->getElementsByTagName('opt1')->item(0);
$devices = ['vtnet0' => ['mtu' => 1500]];
$save = static fn(array $values, DOMElement $element, string $role, string $device) => $links->save($doc, $element, $role, $device, $values, $devices, 'none');
refused(static fn() => $save(['spoofmac' => '01:00:5e:00:00:01'], $wan, 'wan', 'vtnet0'), 'spoofmac');
refused(static fn() => $save(['spoofmac' => '02:00:00:00:00:01'], $opt, 'opt1', 'vtnet0.10'), 'spoofmac');
refused(static fn() => $save(['mtu' => '100'], $wan, 'wan', 'vtnet0'), 'mtu');
refused(static fn() => $save(['mtu' => '9000'], $opt, 'opt1', 'vtnet0.10'), 'mtu');
refused(static fn() => $save(['mss' => '100'], $wan, 'wan', 'vtnet0'), 'mss');
refused(static fn() => $save(['mediaopt' => '10baseT/UTP'], $wan, 'wan', 'vtnet0'), 'mediaopt');
$save(['spoofmac' => '02-00-00-00-00-AA', 'mtu' => '1400', 'mss' => '1400', 'mediaopt' => '1000baseT full-duplex'], $wan, 'wan', 'vtnet0');
linkCheck(LinkSettings::saved($wan) === ['spoofmac' => '02:00:00:00:00:aa', 'mtu' => '1400', 'mss' => '1400', 'mediaopt' => '1000baseT full-duplex'], 'Saved link values.');
$save([], $wan, 'wan', 'vtnet0');
linkCheck(LinkSettings::saved($wan)['mtu'] === '1400', 'A save without the fields keeps them.');

// MSS clamping reaches the packet filter and survives the journal.
$options = PfOptionsConfig::options($doc);
linkCheck(str_contains($options->renderScrub(), "scrub on vtnet0 inet all max-mss 1360 fragment reassemble\nscrub on vtnet0 inet6 all max-mss 1340"),
	'MSS scrub: ' . $options->renderScrub());
linkCheck(PfOptions::fromInput($options->input())->renderScrub() === $options->renderScrub(), 'The journal keeps the MSS clamping.');

// Apply Changes sets the port and restarts the DHCP client only when its file changed.
$directory = sys_get_temp_dir() . '/fs-dhclient-' . bin2hex(random_bytes(4));
$collector = IfconfigFixture::collector("vtnet5: flags=8802<BROADCAST> metric 0 mtu 1500\n\tether 58:9c:fc:00:00:01\n");
$ran = [];
$running = true;
$command = static function (array $argv) use (&$ran, &$running): CommandOutput {
	if ($argv[0] === '/usr/sbin/service') {
		if ($argv[2] === 'onestop') {
			$running = false;
			return new CommandOutput(0, '');
		}
		return new CommandOutput($running ? 0 : 1, '');
	}
	$ran[] = implode(' ', $argv);
	return new CommandOutput(0, '');
};
$opt = linkDoc('<opt2><enable/><if>vtnet5</if><ipaddr>dhcp</ipaddr><dhcphostname>fw1</dhcphostname><spoofmac>02:00:00:00:00:01</spoofmac><mtu>1400</mtu></opt2>');
$addresses = new InterfaceAddresses($collector, $command, new Dhcp4ClientConfig($directory));
$addresses->reconfigure($opt);
linkCheck(in_array('/sbin/ifconfig vtnet5 link 02:00:00:00:00:01', $ran, true) && in_array('/sbin/ifconfig vtnet5 mtu 1400', $ran, true), implode('; ', $ran));
linkCheck(in_array("/sbin/dhclient -b -c $directory/dhclient_opt2.conf vtnet5", $ran, true), 'Client with its file: ' . implode('; ', $ran));
unlink($directory . '/dhclient_opt2.conf');
rmdir($directory);
echo "Interface link and DHCP client settings passed.\n";
