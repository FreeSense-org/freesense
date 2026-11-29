<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* DNS Forwarder: 1.2 settings, dnsmasq arguments, hosts file, exclusion with the DNS Resolver, DHCP and import. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Dns\Forwarder\ForwarderConfig;
use FreeSense\Dns\Forwarder\ForwarderOverrides;
use FreeSense\Dns\Forwarder\ForwarderSettings;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function fwdCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function fwdRefused(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		fwdCheck($error->field === $field, "Wrong field refused: {$error->field} ({$error->getMessage()}), expected $field.");
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

$custom = base64_encode("log-queries\ncache-size=500");
$dnsmasq = '<dnsmasq><enable/><regdhcpstatic/><domain_needed/><no_private_reverse/><interface>lan,lo0</interface><custom_options>' . $custom
	. '</custom_options><hosts><host>nas</host><domain>home.arpa</domain><ip>192.168.1.20</ip><descr>NAS</descr><aliases><item><host>files</host>'
	. '<domain>home.arpa</domain><description></description></item></aliases></hosts>'
	. '<domainoverrides><domain>corp.example</domain><ip>10.9.9.9@192.168.1.1</ip><descr></descr></domainoverrides>'
	. '<domainoverrides><domain>local.example</domain><ip>!</ip><descr></descr></domainoverrides></dnsmasq>';
$xml = '<?xml version="1.0"?><freesense format="2.0"><system><hostname>fw</hostname><domain>home.arpa</domain><dnsserver>192.0.2.53</dnsserver></system>'
	. '<interfaces><lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<dhcpd><lan><enable/><staticmap><mac>00:11:22:33:44:55</mac><ipaddr>192.168.1.40</ipaddr><hostname>printer</hostname></staticmap></lan></dhcpd>'
	. $dnsmasq . '</freesense>';
$document = ConfigurationDocument::parse($xml);

$settings = ForwarderSettings::fromDocument($document);
fwdCheck($settings->enabled() && $settings->listenPort() === 53 && $settings->interfaces === ['lan', 'lo0']
	&& ForwarderSettings::options($settings->customOptions) === ['log-queries', 'cache-size=500'], 'The 1.2 section reads.');
$hosts = ForwarderOverrides::hosts($document);
fwdCheck($hosts[0]['aliases'][0]['host'] === 'files' && ForwarderOverrides::domains($document)[0]['source'] === '192.168.1.1', 'Overrides read.');

$up = InterfaceSnapshot::fromRows([['name' => 'em1', 'flags' => ['UP'], 'addresses' => [['family' => 'inet', 'address' => '192.168.1.1', 'prefix' => 24]]]]);
$plan = ForwarderConfig::fromDocument($document, $up, ['192.0.2.53', '127.0.0.1'], '/tmp/hosts');
$args = $plan->arguments;
foreach (['--keep-in-foreground', '--conf-file=/dev/null', '--no-hosts', '--addn-hosts=/tmp/hosts', '--listen-address=192.168.1.1',
	'--listen-address=127.0.0.1', '--server=/10.in-addr.arpa/', '--server=/31.172.in-addr.arpa/', '--server=/corp.example/10.9.9.9@192.168.1.1',
	'--server=/local.example/', '--rebind-domain-ok=/corp.example/', '--no-resolv', '--server=192.0.2.53', '--stop-dns-rebind', '--all-servers',
	'--domain-needed', '--log-queries', '--cache-size=500', '--dns-forward-max=5000', '--local-ttl=1'] as $argument) {
	fwdCheck(in_array($argument, $args, true), "Missing argument $argument in: " . implode(' ', $args));
}
fwdCheck(!in_array('--cache-size=10000', $args, true) && !in_array('--server=127.0.0.1', $args, true) && !in_array('--bind-interfaces', $args, true),
	'Custom options replace defaults; no loopback upstream.');
foreach (["192.168.1.20\tnas.home.arpa nas", "192.168.1.20\tfiles.home.arpa files", "192.168.1.40\tprinter.home.arpa printer",
	"192.168.1.1\tfw.home.arpa fw", "127.0.0.1\tlocalhost localhost.home.arpa"] as $line) {
	fwdCheck(str_contains($plan->hosts, $line . "\n"), "Missing hosts line $line:\n" . $plan->hosts);
}
fwdCheck(strpos($plan->hosts, 'printer') < strpos($plan->hosts, 'nas.home'), 'Without "DHCP first" the mappings come first (1.2).');
$first = ConfigurationDocument::parse(str_replace('<domain_needed/>', '<domain_needed/><dhcpfirst/><strict_order/><strictbind/><port>5353</port>', $xml));
$plan = ForwarderConfig::fromDocument($first, $up, [], '/tmp/hosts');
fwdCheck(strpos($plan->hosts, 'nas.home') < strpos($plan->hosts, 'printer') && in_array('--port=5353', $plan->arguments, true)
	&& in_array('--strict-order', $plan->arguments, true) && in_array('--bind-interfaces', $plan->arguments, true), 'The other options.');

// Selected interfaces without an address never widen the listener to every interface.
$none = ForwarderConfig::fromDocument(ConfigurationDocument::parse(str_replace('lan,lo0', 'opt7', $xml)), $up, [], '/tmp/hosts');
fwdCheck(array_values(preg_grep('/^--listen-address=/', $none->arguments)) === ['--listen-address=127.0.0.1'], 'Only the loopback.');
$all = ForwarderConfig::fromDocument(ConfigurationDocument::parse(str_replace('<interface>lan,lo0</interface>', '', $xml)), $up, [], '/tmp/hosts');
fwdCheck(preg_grep('/^--listen-address=/', $all->arguments) === [], 'Nothing selected listens everywhere, as 1.2.');
fwdCheck(ForwarderConfig::fromDocument(ConfigurationDocument::parse(str_replace('<dnsmasq><enable/>', '<dnsmasq>', $xml)), $up, []) === null, 'Disabled.');

fwdCheck(ForwarderConfig::servesLocalhost($document) && ForwarderConfig::listensOn($document, 'lan') && !ForwarderConfig::listensOn($document, 'opt2')
	&& !ForwarderConfig::servesLocalhost($first), 'resolv.conf and DHCP follow the listener.');

// ---- Saving -------------------------------------------------------------------------------------------------------------
$values = ['enable' => true, 'regdhcpstatic' => true, 'dhcpfirst' => false, 'no_system_dns' => false, 'strict_order' => false,
	'domain_needed' => true, 'no_private_reverse' => false, 'port' => '', 'interface' => ['lan'], 'strictbind' => false,
	'custom_options' => "log-queries\r\ncache-size=500"];
$revision = ForwarderSettings::revision(...);
ForwarderSettings::save($document, $revision($document), $values, false);
fwdCheck(ForwarderSettings::fromDocument($document)->interfaces === ['lan'] && count(ForwarderOverrides::hosts($document)) === 1,
	'Saving keeps the overrides; unchanged custom options need no extra privilege.');
fwdRefused(fn() => ForwarderSettings::save($document, $revision($document), ['custom_options' => 'dhcp-script=/tmp/x'] + $values, false), 'custom_options');
fwdRefused(fn() => ForwarderSettings::save($document, $revision($document), ['custom_options' => 'bogus'] + $values, true, static fn(): bool => false), 'custom_options');
fwdRefused(fn() => ForwarderSettings::save($document, $revision($document), ['port' => '70000'] + $values, false), 'port');
fwdRefused(fn() => ForwarderSettings::save($document, $revision($document), ['interface' => ['opt9']] + $values, false), 'interface');
$resolver = ConfigurationDocument::parse(str_replace($dnsmasq, '<unbound><enable/></unbound>', $xml));
fwdRefused(fn() => ForwarderSettings::save($resolver, $revision($resolver), ['custom_options' => ''] + $values, false), 'port');
ForwarderSettings::save($resolver, $revision($resolver), ['custom_options' => '', 'port' => '5353'] + $values, false);
ForwarderSettings::requireFreePort($resolver);
$both = ConfigurationDocument::parse(str_replace($dnsmasq, '<unbound><enable/></unbound>' . $dnsmasq, $xml));
fwdRefused(fn() => ForwarderSettings::requireFreePort($both), 'enabled');
$plain = ConfigurationDocument::parse(str_replace(['<enable/><staticmap>', '</staticmap></lan></dhcpd>', '<regdhcpstatic/>'], ['<staticmap>', '</staticmap></lan></dhcpd>', ''], $xml));
fwdRefused(fn() => ForwarderSettings::save($plain, $revision($plain), $values, false), 'regdhcpstatic');

$host = ['host' => 'web', 'domain' => 'home.arpa', 'ip' => '192.168.1.30', 'descr' => '', 'aliases' => [['host' => 'www', 'domain' => 'home.arpa', 'description' => 'x']]];
ForwarderOverrides::saveHost($document, $revision($document), null, $host);
fwdCheck(ForwarderOverrides::hosts($document)[1]['aliases'] === $host['aliases'], 'Additional names are stored.');
fwdRefused(fn() => ForwarderOverrides::saveHost($document, $revision($document), null, $host), 'host');
fwdRefused(fn() => ForwarderOverrides::saveHost($document, $revision($document), null, ['ip' => 'x'] + $host), 'ip');
ForwarderOverrides::removeHost($document, $revision($document), 1);
$domain = ['domain' => '_msdcs.example.org', 'ip' => '10.0.0.1', 'source' => '', 'descr' => ''];
ForwarderOverrides::saveDomain($document, $revision($document), null, $domain, []);
fwdRefused(fn() => ForwarderOverrides::saveDomain($document, $revision($document), null, ['ip' => '#', 'source' => '10.0.0.2'] + $domain, ['10.0.0.2']), 'source');
fwdRefused(fn() => ForwarderOverrides::saveDomain($document, $revision($document), null, ['source' => '10.0.0.3'] + $domain, ['10.0.0.2']), 'source');
fwdRefused(fn() => ForwarderOverrides::saveDomain($document, $revision($document), null, ['ip' => '1.2.3.4 --x'] + $domain, []), 'ip');
ForwarderOverrides::removeDomain($document, $revision($document), 2);

// ---- Import of a 1.2 file ---------------------------------------------------------------------------------------------------
$old = '<?xml version="1.0"?><freesense><version>24.0</version><system><hostname>fw</hostname><domain>home.arpa</domain></system>'
	. '<interfaces><wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr></wan><lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '%s</freesense>';
$services = $dnsmasq
	. '<dyndnses><dyndns><type>cloudflare</type><host>www</host><domainname>example.org</domainname><password>c2VjcmV0</password><interface>wan</interface><enable/></dyndns>'
	. '<dyndns><type>dhs</type><host>old.example.org</host><password>bm90LWluLXJlcG9ydA==</password><interface>wan</interface></dyndns></dyndnses>'
	. '<dnsupdates><dnsupdate><enable/><host>fw.example.org</host><keyname>k</keyname><keydata>abc</keydata><interface>wan</interface><ttl>60</ttl></dnsupdate></dnsupdates>'
	. '<checkipservices><checkipservice><name>x</name><url>https://ip.example.org</url><enable/></checkipservice><disable_factory_default/></checkipservices>'
	. '<wol><wolentry><interface>lan</interface><mac>00:11:22:33:44:55</mac><descr>PC</descr></wolentry><wolentry><interface>lan</interface><mac>zz</mac></wolentry></wol>';
$imported = ConfigurationImporter12::analyse(sprintf($old, $services));
$result = ConfigurationDocument::parse($imported['xml']);
$path = new DOMXPath($result);
fwdCheck($path->query('/freesense/dnsmasq/enable')->length === 1 && $path->query('/freesense/dnsmasq/hosts')->length === 1
	&& $path->query('/freesense/dnsmasq/domainoverrides')->length === 2, 'The forwarder imports.');
fwdCheck($path->query('/freesense/dyndnses/dyndns')->length === 1 && $path->query('/freesense/dnsupdates/dnsupdate')->length === 1
	&& $path->query('/freesense/checkipservices/disable_factory_default')->length === 1 && $path->query('/freesense/wol/wolentry')->length === 1,
	'Dynamic DNS, RFC 2136, Check IP and Wake-on-LAN import.');
$report = implode(' | ', $imported['report']['unsupported']);
fwdCheck(str_contains($report, 'Dynamic DNS client "old.example.org"') && str_contains($report, 'Wake-on-LAN entry') && !str_contains($report, 'bm90LWluLXJlcG9ydA'),
	'Unusable entries are named without secrets: ' . $report);
$conflict = ConfigurationImporter12::analyse(sprintf($old, '<unbound><enable/></unbound>' . $dnsmasq));
fwdCheck((new DOMXPath(ConfigurationDocument::parse($conflict['xml'])))->query('/freesense/dnsmasq/enable')->length === 0
	&& str_contains(implode(' ', $conflict['report']['unsupported']), 'DNS Forwarder'), 'A port conflict imports the forwarder switched off.');
echo "DNS Forwarder tests passed.\n";
