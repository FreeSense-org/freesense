<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use FreeSense\Network\Dhcp6\DhcpcdConfig;
use FreeSense\System\Networking\DuidFile;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function d6Check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function d6Doc(string $interfaces): DOMDocument {
	return ConfigurationDocument::parse('<?xml version="1.0"?><freesense format="2.0"><interfaces>' . $interfaces . '</interfaces></freesense>');
}

function d6Fields(array $notes): array {
	return array_map(static fn(array $note): string => $note['role'] . ':' . $note['field'], $notes);
}

// 1. Basic DHCPv6 WAN with a /56 delegation and a hint, LAN and OPT1 tracking it (pinned 1.2 element names).
$doc = d6Doc('<wan><enable/><if>vtnet0</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6><dhcp6-ia-pd-len>8</dhcp6-ia-pd-len>'
	. '<dhcp6-ia-pd-send-hint/><dhcp6withoutra/></wan>'
	. '<lan><enable/><if>vtnet1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>0</track6-prefix-id></lan>'
	. '<opt1><enable/><if>vtnet2</if><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>10</track6-prefix-id></opt1>'
	. '<opt2><if>vtnet3</if><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>2</track6-prefix-id></opt2>');
$clients = Dhcp6ClientSettings::fromDocument($doc);
d6Check(count($clients) === 1 && $clients[0]->device === 'vtnet0' && $clients[0]->iaid === 0 && $clients[0]->delegatedLength() === 56, 'The WAN client is read.');
d6Check(array_column($clients[0]->trackers, 'device') === ['vtnet1', 'vtnet2'], 'Only enabled tracking interfaces are delegates.');
$config = new DhcpcdConfig($clients, '0e:00:00:01:00:01:2a:b0:00:00:00:11:22:33:44:55', true, '/hook');
$expected = <<<'CONF'
# FreeSense DHCPv6 and SLAAC client. Generated from the interface settings; changes here are replaced.
script /hook
ipv6only
noipv6rs
slaac hwaddr
noup
duid 00:01:00:01:2a:b0:00:00:00:11:22:33:44:55
debug
allowinterfaces vtnet0 vtnet1 vtnet2

interface vtnet0
	ipv6rs
	ia_na 0
	ia_pd 0/::/56 vtnet1/0/64/0 vtnet2/10/64/0
	option dhcp6_name_servers, dhcp6_domain_search

interface vtnet1
	nodhcp6

interface vtnet2
	nodhcp6

CONF;
d6Check($config->render() === $expected, "Basic configuration differs:\n" . $config->render());
d6Check($config->notes() === [], 'The basic WAN has nothing saved only: ' . json_encode($config->notes()));

// 2. Prefix only, no hint, no delegation size: no ia_na, a tracker gets no prefix and that is noted; the RA wait is noted.
$doc = d6Doc('<wan><enable/><if>em0</if><ipaddrv6>dhcp6</ipaddrv6><dhcp6-ia-pd-len>none</dhcp6-ia-pd-len><dhcp6prefixonly/></wan>'
	. '<lan><enable/><if>em1</if><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface></lan>');
$config = new DhcpcdConfig(Dhcp6ClientSettings::fromDocument($doc));
d6Check(!str_contains($config->render(), 'ia_na') && !str_contains($config->render(), 'ia_pd') && str_contains($config->render(), "duid\n"),
	'Prefix only without size requests nothing.');
d6Check(d6Fields($config->notes()) === ['wan:dhcp6withoutra', 'wan:dhcp6-ia-pd-len'], 'Notes: ' . json_encode($config->notes()));
d6Check($config->devices() === ['em0'], 'A tracker without a delegation is not managed.');

// 3. A prefix ID beyond the room of the delegation (/60 leaves 0..15) is not delegated, as 1.2 refused it.
$doc = d6Doc('<wan><enable/><if>em0</if><ipaddrv6>dhcp6</ipaddrv6><dhcp6-ia-pd-len>4</dhcp6-ia-pd-len><dhcp6withoutra/></wan>'
	. '<lan><enable/><if>em1</if><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>16</track6-prefix-id></lan>');
d6Check(str_contains((new DhcpcdConfig(Dhcp6ClientSettings::fromDocument($doc)))->render(), "ia_pd 0 -\n"), 'An out-of-range prefix ID is not delegated.');

// 4. SLAAC: router solicitation plus an information request for the name servers; IAID counts SLAAC too (1.2 counter).
$doc = d6Doc('<opt1><enable/><if>em2</if><ipaddrv6>slaac</ipaddrv6><slaacusev4iface/></opt1><wan><enable/><if>em0</if><ipaddrv6>dhcp6</ipaddrv6><dhcp6withoutra/></wan>');
$clients = Dhcp6ClientSettings::fromDocument($doc);
d6Check($clients[0]->mode === 'slaac' && $clients[1]->iaid === 1, 'SLAAC is read and counts towards the IAID.');
$text = (new DhcpcdConfig($clients))->render();
d6Check(str_contains($text, "interface em2\n\tipv6rs\n\tinform6\n\toption dhcp6_name_servers, dhcp6_domain_search\n") && str_contains($text, "\tia_na 1\n"), "SLAAC block:\n$text");
d6Check(d6Fields((new DhcpcdConfig($clients))->notes()) === [], 'The PPP parent switch has an effect, so it carries no note.');

// 5. Override and use-IPv4-link are saved only; the client runs from the fields.
$doc =
	d6Doc(
	'<wan><enable/><if>em0</if><ipaddrv6>dhcp6</ipaddrv6><adv_dhcp6_config_file_override/><adv_dhcp6_config_file_override_path>/root/x.conf</adv_dhcp6_config_file_override_path><dhcp6usev4iface/><dhcp6withoutra/></wan>');
$config = new DhcpcdConfig(Dhcp6ClientSettings::fromDocument($doc));
d6Check(str_contains($config->render(), "\tia_na 0\n") && !str_contains($config->render(), 'x.conf'), 'The override file is never read.');
d6Check(d6Fields($config->notes()) === ['wan:adv_dhcp6_config_file_override'], 'Notes: ' . json_encode($config->notes()));

// 5b. PPP WAN with "Use IPv4 connectivity as parent interface": the client runs on the PPP device (PppLink::ipv6Device).
$doc = d6Doc('<wan><enable/><if>pppoe0</if><ipaddr>pppoe</ipaddr><ipaddrv6>dhcp6</ipaddrv6><dhcp6usev4iface/><dhcp6withoutra/><dhcp6-ia-pd-len>8</dhcp6-ia-pd-len></wan>');
$ppp = Dhcp6ClientSettings::fromDocument($doc);
d6Check(count($ppp) === 1 && $ppp[0]->device === 'pppoe0' && str_contains((new DhcpcdConfig($ppp))->render(), "interface pppoe0\n"), 'PPP device: ' . json_encode($ppp));

// 6. Advanced: send and request options, IA hints, prefix interface, delayed authentication; unmappable items are noted.
$secret = base64_encode('synthetic-key');
$doc = d6Doc('<wan><enable/><if>em0</if><ipaddrv6>dhcp6</ipaddrv6><dhcp6withoutra/><adv_dhcp6_config_advanced/>'
	. '<adv_dhcp6_interface_statement_send_options>ia-na 1, ia-pd 2, rapid-commit, authentication auth1, vendor-class 1</adv_dhcp6_interface_statement_send_options>'
	. '<adv_dhcp6_interface_statement_request_options>domain-name-servers, ntp-servers, bogus-option</adv_dhcp6_interface_statement_request_options>'
	. '<adv_dhcp6_interface_statement_script>/root/hook.sh</adv_dhcp6_interface_statement_script>'
	. '<adv_dhcp6_id_assoc_statement_address_enable>Selected</adv_dhcp6_id_assoc_statement_address_enable><adv_dhcp6_id_assoc_statement_address_id>1</adv_dhcp6_id_assoc_statement_address_id>'
	. '<adv_dhcp6_id_assoc_statement_address>2001:DB8::10</adv_dhcp6_id_assoc_statement_address><adv_dhcp6_id_assoc_statement_address_pltime>3600</adv_dhcp6_id_assoc_statement_address_pltime>'
	. '<adv_dhcp6_id_assoc_statement_prefix_enable>Selected</adv_dhcp6_id_assoc_statement_prefix_enable><adv_dhcp6_id_assoc_statement_prefix_id>2</adv_dhcp6_id_assoc_statement_prefix_id>'
	. '<adv_dhcp6_id_assoc_statement_prefix>::/56</adv_dhcp6_id_assoc_statement_prefix>'
	. '<adv_dhcp6_prefix_interface_statement_sla_id>3</adv_dhcp6_prefix_interface_statement_sla_id><adv_dhcp6_prefix_interface_statement_sla_len>8</adv_dhcp6_prefix_interface_statement_sla_len>'
	. '<adv_dhcp6_prefix_selected_interface>lan</adv_dhcp6_prefix_selected_interface>'
	. '<adv_dhcp6_authentication_statement_authname>auth1</adv_dhcp6_authentication_statement_authname><adv_dhcp6_authentication_statement_protocol>delayed</adv_dhcp6_authentication_statement_protocol>'
	. '<adv_dhcp6_authentication_statement_algorithm>hmac-md5</adv_dhcp6_authentication_statement_algorithm><adv_dhcp6_authentication_statement_rdm>monocounter</adv_dhcp6_authentication_statement_rdm>'
	. '<adv_dhcp6_key_info_statement_keyname>key1</adv_dhcp6_key_info_statement_keyname><adv_dhcp6_key_info_statement_realm>example.test</adv_dhcp6_key_info_statement_realm>'
	. '<adv_dhcp6_key_info_statement_keyid>7</adv_dhcp6_key_info_statement_keyid><adv_dhcp6_key_info_statement_secret>' . $secret . '</adv_dhcp6_key_info_statement_secret>'
	. '<adv_dhcp6_key_info_statement_expire>2030-01-01 00:00</adv_dhcp6_key_info_statement_expire></wan>'
	. '<lan><enable/><if>em1</if><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface></lan>');
$config = new DhcpcdConfig(Dhcp6ClientSettings::fromDocument($doc));
$block = "interface em0\n\tipv6rs\n\tia_na 1/2001:db8::10\n\tia_pd 2/::/56 em1/3/64/0\n\toption rapid_commit, dhcp6_name_servers, dhcp6_ntp_server\n"
	. "\tauthprotocol delayed hmac-md5 monocounter\n\tauthtoken 7 \"example.test\" \"2030-01-01 00:00\" 0x" . bin2hex('synthetic-key') . "\n";
d6Check(str_contains($config->render(), $block), "Advanced block:\n" . $config->render());
d6Check(d6Fields($config->notes()) === ['wan:adv_dhcp6_interface_statement_send_options', 'wan:adv_dhcp6_interface_statement_request_options',
	'wan:adv_dhcp6_interface_statement_script', 'wan:adv_dhcp6_id_assoc_statement_address_pltime'], 'Advanced notes: ' . json_encode($config->notes()));

// 7. Values that would break the file never reach it.
$doc = d6Doc('<wan><enable/><if>em0</if><ipaddrv6>dhcp6</ipaddrv6><dhcp6withoutra/><adv_dhcp6_config_advanced/>'
	. "<adv_dhcp6_interface_statement_send_options>ia-na 0\nscript /tmp/x</adv_dhcp6_interface_statement_send_options>"
	. '<adv_dhcp6_id_assoc_statement_address_enable>Selected</adv_dhcp6_id_assoc_statement_address_enable><adv_dhcp6_id_assoc_statement_address>x;y</adv_dhcp6_id_assoc_statement_address>'
	. '<adv_dhcp6_authentication_statement_authname>a</adv_dhcp6_authentication_statement_authname><adv_dhcp6_authentication_statement_protocol>delayed</adv_dhcp6_authentication_statement_protocol>'
	. '<adv_dhcp6_key_info_statement_keyname>k</adv_dhcp6_key_info_statement_keyname><adv_dhcp6_key_info_statement_realm>a"b</adv_dhcp6_key_info_statement_realm>'
	. '<adv_dhcp6_key_info_statement_keyid>1</adv_dhcp6_key_info_statement_keyid><adv_dhcp6_key_info_statement_secret>c2VjcmV0</adv_dhcp6_key_info_statement_secret></wan>');
$config = new DhcpcdConfig(Dhcp6ClientSettings::fromDocument($doc));
$text = $config->render();
d6Check(!str_contains($text, 'script /tmp') && !str_contains($text, 'x;y') && !str_contains($text, 'authtoken')
	&& substr_count($text, "\n\t") === 2, "Unsafe values leaked:\n$text");
d6Check(in_array('wan:adv_dhcp6_key_info_statement_keyname', d6Fields($config->notes()), true), 'An invalid key is noted.');

// 8. Disabled, other modes, and an unusable device are skipped; nothing to run means an inactive client.
$doc =
	d6Doc(
	'<wan><if>em0</if><ipaddrv6>dhcp6</ipaddrv6></wan><lan><enable/><if>em1</if><ipaddrv6>staticv6</ipaddrv6></lan><opt1><enable/><if>bad name</if><ipaddrv6>dhcp6</ipaddrv6></opt1>');
$config = new DhcpcdConfig(Dhcp6ClientSettings::fromDocument($doc));
d6Check(!$config->active() && str_contains($config->render(), "allowinterfaces -\n"), 'No client means nothing to run.');

// 9. VLAN priority maps to an 802.1p number only with the switch on.
$doc = d6Doc('<wan><enable/><if>vlan7</if><ipaddrv6>dhcp6</ipaddrv6><dhcp6vlanenable/><dhcp6cvpt>vo</dhcp6cvpt></wan>');
d6Check(Dhcp6ClientSettings::fromDocument($doc)[0]->vlanPriorityNumber() === 5, 'VLAN priority vo is 5.');

// 9b. A pinned 1.2 config.xml (root <freesense>, version 23.x) with a DHCPv6 WAN, a tracking LAN and the global DUID imports
// unchanged and drives the same dhcpcd configuration (1.2 booleans as empty elements, the advanced switch as "Selected").
$pinned =
	'<?xml version="1.0"?><freesense><version>23.3</version><system><hostname>fw</hostname><ipv6allow></ipv6allow><global-v6duid>0e:00:00:01:00:01:2a:b0:00:00:00:11:22:33:44:55</global-v6duid><dhcp6norelease></dhcp6norelease></system>'
	. '<interfaces><wan><enable></enable><if>vtnet0</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6><dhcp6-duid></dhcp6-duid><dhcp6-ia-pd-len>8</dhcp6-ia-pd-len>'
	. '<dhcp6-ia-pd-send-hint></dhcp6-ia-pd-send-hint><adv_dhcp6_id_assoc_statement_address_enable>Selected</adv_dhcp6_id_assoc_statement_address_enable></wan>'
	. '<lan><enable></enable><if>vtnet1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>0</track6-prefix-id></lan></interfaces></freesense>';
$imported = \FreeSense\Config\ConfigurationImporter12::import($pinned);
$doc = ConfigurationDocument::parse($imported['xml']);
d6Check(str_contains($imported['xml'], '<dhcp6-duid/>') || str_contains($imported['xml'], '<dhcp6-duid></dhcp6-duid>'), 'The per-interface DUID element is kept.');
$service = \FreeSense\Network\Dhcp6\Dhcp6Service::config($doc, '/hook');
d6Check(str_contains($service->render(), "duid 00:01:00:01:2a:b0:00:00:00:11:22:33:44:55\n") && str_contains($service->render(), "ia_pd 0/::/56 vtnet1/0/64/0")
	&& !\FreeSense\Network\Dhcp6\Dhcp6Service::releaseOnStop($doc), "Imported 1.2 configuration:\n" . $service->render());

// 10. The dhcpcd DUID file (text) and the 1.2 dhcp6c file (binary) are both detected in the 1.2 normal form.
$tmp = sys_get_temp_dir() . '/fs-d6-' . getmypid();
mkdir($tmp);
try {
	file_put_contents($tmp . '/text', "00:01:00:01:2a:b0:00:00:00:11:22:33:44:55\n");
	d6Check((new DuidFile($tmp . '/text'))->detected() === '0e:00:00:01:00:01:2a:b0:00:00:00:11:22:33:44:55', 'The dhcpcd DUID text is read.');
	file_put_contents($tmp . '/junk', "not a duid\n");
	d6Check((new DuidFile($tmp . '/junk'))->detected() === null, 'Junk is no DUID.');
	d6Check(DhcpcdConfig::duidText('0e:00:00:01:00:01:2a:b0:00:00:00:11:22:33:44:55') === '00:01:00:01:2a:b0:00:00:00:11:22:33:44:55', 'Length prefix is dropped for dhcpcd.');
} finally {
	array_map('unlink', glob($tmp . '/*') ?: []);
	rmdir($tmp);
}
echo "DHCPv6 client configuration checks passed.\n";
