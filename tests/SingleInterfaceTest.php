<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* A single-interface appliance: the compiled policy, the management permit, the fallback and the switch from a router. */

use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Management\ManagementSources;
use FreeSense\Management\WebUiSettings;
use FreeSense\Management\WebUiState;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\SingleInterface;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

const ADMIN = '<system><hostname>fs-test</hostname><group><name>admins</name><member>0</member></group><user><name>admin</name><uid>0</uid>'
	. '<bcrypt-hash>$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234</bcrypt-hash></user>%s</system>';
const WAN_DHCP = '<wan><enable/><single/><if>em0</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>';
const WAN_STATIC = '<wan><enable/><single/><if>em0</if><ipaddr>192.168.10.5</ipaddr><subnet>24</subnet></wan>';
const WAN_PUBLIC = '<wan><enable/><single/><if>em0</if><ipaddr>203.0.113.10</ipaddr><subnet>24</subnet><upstream4>203.0.113.1</upstream4></wan>';

function check(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

function xml(string $interfaces, string $system = '', string $rest = '<lan_webui><mode>enabled</mode></lan_webui>'): string {
	return '<freesense format="2.0">' . sprintf(ADMIN, $system) . '<interfaces>' . $interfaces . '</interfaces>' . $rest . '</freesense>';
}

function doc(string $xml): DOMDocument {
	return ConfigurationDocument::parse($xml);
}

/** The lines that pass anything inbound. */
function passes(string $text): array {
	return array_values(preg_grep('/^pass in\b/', explode("\n", $text)));
}

$dirs = [];
function fixture(string $xml): array {
	global $dirs;
	$dir = sys_get_temp_dir() . '/freesense-single-' . bin2hex(random_bytes(8));
	mkdir($dir, 0700);
	$dirs[] = $dir;
	$store = new ConfigurationStore($dir);
	$store->save($xml);
	$kernel = new TestPacketFilter();
	$service = new PolicyActivation($store, new ActivationJournal($dir), $kernel);
	return [$store, $kernel, $service, new DefaultPolicy($store, $service)];
}

try {
	// Topology: a chosen WAN alone is a single appliance; a WAN beside an OPT without a LAN is not, and has no management interface.
	check(ApplianceTopology::of(doc(xml(WAN_STATIC)))->single, 'WAN only is not single.');
	$several = ApplianceTopology::of(doc(xml(WAN_STATIC . '<opt1><enable/><if>em1</if></opt1>')));
	check(!$several->single && $several->managementRole === null, 'Several interfaces without a LAN have no management role.');
	check(WebUiSettings::resolve(doc(xml(WAN_STATIC . '<opt1><enable/><if>em1</if></opt1>')))->state === WebUiState::LanUnassigned, 'Management without a LAN.');

	// Static address without a gateway: compiled and confirmed, no NAT, no pass but management from private networks.
	[$store, $kernel, $service, $default] = fixture(xml(WAN_STATIC, '<ssh><enable>enabled</enable></ssh>'));
	$result = $default->ensure();
	check($result['state'] === 'confirmed' && $kernel->native['enabled'], 'Single baseline: ' . $result['message']);
	$text = SavedCandidate::fromDocument($store->document())->text;
	check(str_starts_with($text, "block drop all\n") && !str_contains($text, 'nat on') && !str_contains($text, 'from any to 192.168.10.5'), $text);
	$management = array_values(preg_grep('/to 192\.168\.10\.5 port/', passes($text)));
	check(count($management) === 6 && str_contains($management[0], 'on em0 inet proto tcp from 10.0.0.0/8 to 192.168.10.5 port 443')
		&& str_contains($management[5], 'from 192.168.0.0/16 to 192.168.10.5 port 22'), implode("\n", $management));
	check((new StoredPolicy($store))->read()['rules'] === [], 'The single default has rules.');
	check($default->ensure()['state'] === 'unchanged', 'The single default is not stable.');

	// A public address is never open to its neighbours or the internet without a rule.
	[$store, , , $default] = fixture(xml(WAN_PUBLIC));
	check($default->ensure()['state'] === 'confirmed', 'Public single baseline.');
	$text = SavedCandidate::fromDocument($store->document())->text;
	check(!preg_match('/pass in[^\n]* from any to 203\.0\.113\.10/', $text) && !str_contains($text, 'from 203.0.113.0/24 to 203.0.113.10 port'), $text);

	// DHCP: the permit names the device, so a new lease changes nothing; an ordinary WAN rule needs no lease or reply-to.
	[$store, $kernel, $service, $default] = fixture(xml(WAN_DHCP));
	$result = $default->ensure();
	check($result['state'] === 'confirmed', 'DHCP single baseline: ' . $result['message']);
	$candidate = SavedCandidate::fromDocument($store->document());
	check($candidate->lanDevice === null && $candidate->dhcpDevice === null && str_contains($candidate->text, 'from 172.16.0.0/12 to (em0) port 443'), $candidate->text);
	$a = WebUiSettings::resolve($store->document(), static fn(): string => '192.168.1.20');
	$b = WebUiSettings::resolve($store->document(), static fn(): string => '192.168.1.99');
	check($a->permit() === $b->permit() && $a->url() === 'https://192.168.1.20/' && $a->endpoint(str_repeat('a', 64))->address === '192.168.1.20',
		'The DHCP listener does not follow the address.');
	check(WebUiSettings::resolve($store->document(), static fn(): ?string => null)->url() === null, 'A DHCP WebUI without a lease has a URL.');
	$policy = new StoredPolicy($store);
	$policy->replace($policy->read()['revision'], [['enabled' => true, 'interface' => 'wan', 'action' => 'pass', 'protocol' => 'tcp',
		'source' => 'any', 'destination' => 'any', 'destination_port' => 80]]);
	$service->apply($service->status()['configured_sha256']);
	$text = SavedCandidate::fromDocument($store->document())->text;
	check(str_contains($text, 'pass in quick on em0') && !str_contains($text, 'reply-to') && str_contains($text, 'tagged FS_WAN_PASS'), $text);
	check($default->ensure()['state'] === 'operator', 'An operator rule was treated as the default.');
	// A cold boot restores the confirmed generation, and the journal replays without a LAN.
	$kernel->reset();
	$service->recover();
	check($kernel->native['enabled'], 'Cold boot did not restore the single policy.');

	// A LAN rule cannot compile without a LAN.
	$policy->replace($policy->read()['revision'], []);
	$failed = false;
	try {
		$policy->replace($policy->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any']]);
		SavedCandidate::fromDocument($store->document());
	} catch (InvalidArgumentException) {
		$failed = true;
	}
	check($failed, 'A LAN rule compiled without a LAN.');

	// The only interface takes a static address without a gateway; with a router it does not.
	$only = doc(xml(WAN_DHCP));
	(new FreeSense\Network\Interfaces\WanAddress(new ConfigurationStore($dirs[0]), IfconfigFixture::collector(
		"em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n")))->edit($only, 'em0', '192.168.10.9/24', null);
	check((new DOMXPath($only))->query('/freesense/interfaces/wan/upstream4')->length === 0
		&& FreeSense\Network\Interfaces\WanAddress::validatedSettings($only) === null, $only->saveXML());

	// Anti-lockout disabled: no automatic permit at all (1.2).
	check(ManagementPermit::fromDocument(doc(xml(WAN_STATIC, '<webgui><noantilockout/></webgui>')))->render() === '', 'noantilockout still passes.');

	// Secure Shell stays reachable on the local network while the WebUI is off.
	$off = xml(WAN_STATIC, '<ssh><enable>enabled</enable></ssh>', '<lan_webui><mode>disabled</mode></lan_webui>');
	$shell = ManagementPermit::fromDocument(doc($off))->render();
	check(substr_count($shell, "\n") === 3 && str_contains($shell, 'port 22') && !str_contains($shell, 'port 443'), $shell);

	// Allowed networks replace the default; "any" cannot be written, and the mode change keeps them.
	$d = doc(xml(WAN_STATIC));
	WebUiSettings::setSources($d, ['203.0.113.7', '100.64.0.0/10']);
	WebUiSettings::setMode($d, 'enabled', 8443);
	check(ManagementSources::of($d) === ['203.0.113.7', '100.64.0.0/10'] && WebUiSettings::resolve($d)->port === 8443, 'Sources were lost.');
	foreach (['0.0.0.0/0', '128.0.0.0/1', '10.0.0.1/8', 'any'] as $bad) {
		try {
			ManagementSources::parse([$bad]);
			throw new RuntimeException("Accepted the source $bad.");
		} catch (InvalidArgumentException) {
		}
	}
	WebUiSettings::setSources($d, []);
	check(ManagementSources::of($d) === ManagementSources::PRIVATE, 'The default sources did not return.');

	// Fail-closed fallback: loopback and management from the allowed networks only.
	$fallback = FallbackFirewall::rules(doc(xml(WAN_DHCP, '<ssh><enable>enabled</enable></ssh>')));
	check(str_contains($fallback, 'on em0 inet proto tcp from 10.0.0.0/8 to (em0) port = 443') && !str_contains($fallback, 'from any to (em0)')
		&& substr_count($fallback, 'pass in') === 6, $fallback);
	$lanFallback = FallbackFirewall::rules(doc(xml('<lan><enable/><if>em1</if><ipaddr>dhcp</ipaddr></lan>' . WAN_DHCP)));
	check(str_contains($lanFallback, 'on em1 inet proto tcp from (em1:network) to (em1) port = 443'), $lanFallback);

	// A router becomes a single appliance as the 1.2 console assignment without a LAN did.
	$router = doc(xml('<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4><blockpriv/><blockbogons/></wan>'
		. '<lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan><opt1><enable/><if>em2</if></opt1>', '<webgui><noantilockout/></webgui>',
		'<dhcpd><lan><enable/></lan></dhcpd><nat><outbound><mode>automatic</mode></outbound></nat><unbound><enable/><active_interface>lo0,lan</active_interface></unbound>'
		. '<firewall><rule id="' . str_repeat('1', 32) . '" enabled="true" action="pass" source="any" destination="any" description="' . DefaultPolicy::LAN_IPV4 . '"/>'
		. '<rule id="' . str_repeat('2', 32) . '" enabled="true" action="block" source="any" destination="any" interface="opt1"/>'
		. '<rule id="' . str_repeat('3', 32) . '" enabled="true" action="block" source="any" destination="any" interface="wan"/></firewall>'));
	check(in_array('LAN interface', SingleInterface::removes($router), true), 'The removal list is incomplete.');
	SingleInterface::apply($router, 'em0', '192.168.5.2/24', '192.168.5.1');
	$path = new DOMXPath($router);
	check(ApplianceTopology::of($router)->single && $path->evaluate('string(/freesense/interfaces/wan/upstream4)') === '192.168.5.1'
		&& $path->query('/freesense/interfaces/wan/blockpriv')->length === 0 && $path->query('/freesense/interfaces/wan/blockbogons')->length === 1
		&& $path->query('/freesense/nat | /freesense/dhcpd/lan | /freesense/system/webgui/noantilockout')->length === 0
		&& $path->evaluate('string(/freesense/unbound/active_interface)') === 'lo0'
		&& $path->query('/freesense/firewall/rule')->length === 2
		&& $path->query('/freesense/firewall/rule[@interface="opt1"][@enabled="false"]')->length === 1
		&& $path->query('/freesense/firewall/rule[@interface="wan"][@enabled="true"]')->length === 1, $router->saveXML());
	check(SavedCandidate::fromDocument($router)->lanDevice === null, 'The switched configuration does not compile.');
	// Anything else that uses a removed interface stops the switch.
	$used = doc(xml(WAN_STATIC . '<lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>', '',
		'<interface_groups><group><name>g</name><members>lan</members></group></interface_groups>'));
	try {
		SingleInterface::apply($used, 'em1', 'dhcp');
		throw new LogicException('A used interface was removed.');
	} catch (DomainException) {
	}

	// Back to a router: assigning a LAN again creates the default LAN rules over the empty single default.
	[$store, , , $default] = fixture(xml(WAN_STATIC));
	$default->ensure();
	$store->save(xml('<lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em0</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'));
	$again = $default->ensure();
	check($again['state'] === 'confirmed' && str_contains(SavedCandidate::fromDocument($store->document())->text, 'pass in quick on em1'), $again['message']);

	// The explicit choices write the marker: importing a one-interface 1.2 file does, a LAN assignment removes it.
	$imported = doc(FreeSense\Config\ConfigurationImporter12::analyse('<pfsense><version>23.3</version><interfaces><wan><enable/><if>em0</if>'
		. '<ipaddr>dhcp</ipaddr></wan></interfaces></pfsense>')['xml']);
	check(ApplianceTopology::of($imported)->single, 'An imported one-interface file is not a single appliance.');
	$assign = FreeSense\Network\Interfaces\LanAssignment::present('em1', IfconfigFixture::collector(
		"em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"));
	check(!str_contains($assign->apply(xml(WAN_STATIC)), '<single/>'), 'The choice survived a LAN assignment.');

	echo "Single-interface appliance: topology, baseline, permit sources, DHCP listener, WAN rules, SSH, fallback and switching checks passed.\n";
} finally {
	foreach ($dirs as $dir) {
		foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
			if (is_file($entry)) {
				unlink($entry);
			}
		}
		@rmdir($dir);
	}
}
