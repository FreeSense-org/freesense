<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Accounts\AdministratorAccount;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Installer\FirstBootSettings;
use FreeSense\Management\WebUiSettings;
use FreeSense\Management\WebUiState;
use FreeSense\Network\Interfaces\WanAddress;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkSettings(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function refusesSettings(array $input, string $message): void {
	try {
		FirstBootSettings::fromArray($input);
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException($message);
}

$base = ['version' => 1, 'wan' => ['device' => 'em0'], 'lan' => ['device' => 'em1', 'address' => '192.168.1.1', 'prefix' => 24]];
$with = static fn(array $over): array => array_replace_recursive($base, $over);

// Defaults: DHCP WAN, DHCP server on the LAN with a pool that avoids the router, WebUI on 443.
$settings = FirstBootSettings::fromArray($base);
$xml = $settings->apply(ConfigurationStore::INITIAL_XML);
$doc = ConfigurationDocument::parse($xml);
$xp = new DOMXPath($doc);
checkSettings($xp->evaluate('string(/freesense/system/hostname)') === 'FreeSense' && $xp->evaluate('string(/freesense/system/domain)') === 'home.arpa', 'Name defaults.');
checkSettings($xp->evaluate('string(/freesense/interfaces/wan/upstream4)') === 'dhcp' && $xp->evaluate('string(/freesense/interfaces/wan/ipaddr)') === 'dhcp'
	&& $xp->evaluate('string(/freesense/interfaces/wan/ipaddrv6)') === 'dhcp6', 'DHCP WAN.');
checkSettings($xp->evaluate('string(/freesense/interfaces/lan/ipaddr)') === '192.168.1.1' && $xp->evaluate('string(/freesense/interfaces/lan/subnet)') === '24', 'LAN address.');
checkSettings($xp->evaluate('string(/freesense/dhcpd/lan/range/from)') === '192.168.1.100'
	&& $xp->evaluate('string(/freesense/dhcpd/lan/range/to)') === '192.168.1.199', 'Default DHCP pool.');
checkSettings($xp->evaluate('string(/freesense/lan_webui/mode)') === 'enabled' && $xp->evaluate('string(/freesense/lan_webui/port)') === '443', 'WebUI default.');
checkSettings($xp->evaluate('count(/freesense/system/user[name="admin"])') === 1.0, 'The factory administrator survives.');
checkSettings($xp->evaluate('boolean(/freesense/restapi/enable)') === false, 'The REST API is off on a fresh install, also with the WebUI.');
checkSettings($xp->evaluate('boolean(/freesense/unbound/enable)') === true && $xp->evaluate('string(/freesense/unbound/active_interface)') === 'lo0,lan',
	'The DNS Resolver serves the LAN, as the 1.2 factory configuration did.');

// The generated configuration satisfies the System\'s own readers.
checkSettings(WanAddress::validatedSettings($doc) === ['em0', 'dhcp', null, 'dhcp'], 'The System reads the DHCP WAN selection.');
$withPassword = AdministratorAccount::withHash($xml, password_hash('a long installer test password', PASSWORD_BCRYPT));
$resolution = WebUiSettings::resolve(ConfigurationDocument::parse($withPassword));
checkSettings($resolution->state === WebUiState::Active, 'With an administrator password the WebUI resolves as active on the LAN address.');
checkSettings($resolution->address === '192.168.1.1' && $resolution->device === 'em1' && $resolution->port === 443, 'The WebUI listens on the LAN address.');

// Static WAN, custom names, DNS, a custom pool and a custom WebUI port.
$custom = FirstBootSettings::fromArray($with(['hostname' => 'edge-1', 'domain' => 'corp.example', 'timezone' => 'Europe/Copenhagen', 'dns' => ['1.1.1.1', '2606:4700:4700::1111'],
	'wan' => ['mode' => 'static', 'address' => '203.0.113.10', 'prefix' => 24, 'gateway' => '203.0.113.1', 'ipv6' => 'none'],
	'lan' => ['address' => '10.20.0.1', 'prefix' => 16, 'from' => '10.20.5.1', 'to' => '10.20.5.250'], 'webui' => ['mode' => 'enabled', 'port' => 8443]]));
$cdoc = ConfigurationDocument::parse($custom->apply(ConfigurationStore::INITIAL_XML, static fn(string $device): bool => in_array($device, ['em0', 'em1'], true)));
$cx = new DOMXPath($cdoc);
checkSettings($cx->evaluate('string(/freesense/system/hostname)') === 'edge-1' && $cx->evaluate('string(/freesense/system/timezone)') === 'Europe/Copenhagen', 'Custom names.');
checkSettings($cx->evaluate('count(/freesense/system/dnsserver)') === 2.0, 'Both DNS servers.');
checkSettings($cx->evaluate('string(/freesense/interfaces/wan/ipaddr)') === '203.0.113.10' && $cx->evaluate('string(/freesense/interfaces/wan/upstream4)') === '203.0.113.1'
	&& $cx->evaluate('count(/freesense/interfaces/wan/ipaddrv6)') === 0.0, 'Static WAN without IPv6.');
checkSettings($cx->evaluate('string(/freesense/lan_webui/port)') === '8443' && $cx->evaluate('string(/freesense/dhcpd/lan/range/from)') === '10.20.5.1', 'Custom port and pool.');
checkSettings(WanAddress::validatedSettings($cdoc) === ['em0', '203.0.113.10', '24', '203.0.113.1'], 'The System reads the static WAN selection.');

// DHCP off and WebUI off.
$quiet = FirstBootSettings::fromArray($with(['lan' => ['dhcp' => false], 'webui' => ['mode' => 'disabled']]));
$qx = new DOMXPath(ConfigurationDocument::parse($quiet->apply(ConfigurationStore::INITIAL_XML)));
checkSettings($qx->evaluate('count(/freesense/dhcpd)') === 0.0 && $qx->evaluate('string(/freesense/lan_webui/mode)') === 'disabled', 'Quiet LAN.');
checkSettings($qx->evaluate('boolean(/freesense/restapi)') === false, 'Nothing but System > REST API switches the API on.');

// JSON round trip and the private-file size limit.
checkSettings(FirstBootSettings::fromJson($custom->toJson())->toJson() === $custom->toJson(), 'The handoff file round-trips.');
try {
	FirstBootSettings::fromJson(str_repeat(' ', 9000) . '{}');
	throw new RuntimeException('An oversized handoff must be refused.');
} catch (InvalidArgumentException) {
}

// A device that is not on this machine stops the first boot instead of writing a broken configuration.
try {
	$settings->apply(ConfigurationStore::INITIAL_XML, static fn(string $device): bool => $device === 'em0');
	throw new RuntimeException('An absent LAN device must be refused.');
} catch (RuntimeException $error) {
	checkSettings(str_contains($error->getMessage(), 'em1'), 'The refusal names the missing device.');
}

// Refusals.
refusesSettings($with(['hostname' => '-bad']), 'Host name starting with a dash.');
refusesSettings($with(['hostname' => 'a b']), 'Host name with a space.');
refusesSettings($with(['domain' => 'Bad_Domain']), 'Domain with an underscore.');
refusesSettings($with(['timezone' => '../etc/passwd']), 'Time zone path escape.');
refusesSettings($with(['dns' => ['not-an-address']]), 'DNS entry that is not an address.');
refusesSettings($with(['dns' => ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9']]), 'Five DNS servers.');
refusesSettings($with(['lan' => ['device' => 'em0']]), 'WAN and LAN on one device.');
refusesSettings($with(['wan' => ['device' => 'em 0']]), 'Device with a space.');
refusesSettings($with(['wan' => ['mode' => 'pppoe']]), 'Unknown WAN mode.');
refusesSettings($with(['wan' => ['mode' => 'static']]), 'Static WAN without an address.');
refusesSettings($with(['wan' => ['mode' => 'static', 'address' => '203.0.113.10', 'prefix' => 24, 'gateway' => '198.51.100.1']]), 'Gateway outside the WAN network.');
refusesSettings($with(['wan' => ['mode' => 'static', 'address' => '203.0.113.10', 'prefix' => 24, 'gateway' => '203.0.113.10']]), 'Gateway equal to the address.');
refusesSettings($with(['wan' => ['address' => '203.0.113.10']]), 'An address on a DHCP WAN.');
refusesSettings($with(['wan' => ['mode' => 'static', 'address' => '192.168.1.50', 'prefix' => 24, 'gateway' => '192.168.1.254']]), 'WAN and LAN networks overlap.');
refusesSettings($with(['lan' => ['address' => '192.168.1.0']]), 'LAN address equal to the network address.');
refusesSettings($with(['lan' => ['address' => '192.168.1.255']]), 'LAN address equal to the broadcast address.');
refusesSettings($with(['lan' => ['address' => '192.168.1.256']]), 'Invalid LAN address.');
refusesSettings($with(['lan' => ['address' => '192.168.001.1']]), 'LAN address with leading zeros.');
refusesSettings($with(['lan' => ['prefix' => 31]]), 'LAN prefix too long.');
refusesSettings($with(['lan' => ['prefix' => 4]]), 'LAN prefix too short.');
refusesSettings($with(['lan' => ['from' => '192.168.1.1', 'to' => '192.168.1.50']]), 'DHCP range including the router.');
refusesSettings($with(['lan' => ['from' => '192.168.2.10', 'to' => '192.168.2.50']]), 'DHCP range off the LAN.');
refusesSettings($with(['lan' => ['from' => '192.168.1.50', 'to' => '192.168.1.10']]), 'DHCP range backwards.');
refusesSettings($with(['lan' => ['dhcp' => false, 'from' => '192.168.1.10', 'to' => '192.168.1.20']]), 'A range without a DHCP server.');
refusesSettings($with(['webui' => ['port' => 22]]), 'WebUI on the SSH port.');
refusesSettings($with(['webui' => ['port' => 70000]]), 'WebUI port out of range.');
refusesSettings($with(['webui' => ['mode' => 'maybe']]), 'Unknown WebUI mode.');
refusesSettings($with(['surprise' => true]), 'Unknown field.');
refusesSettings(['version' => 2] + $base, 'Unknown version.');
refusesSettings(['version' => 1, 'wan' => ['device' => 'em0']], 'Missing LAN.');
// Only an explicit null LAN describes a single-interface appliance.
if (FirstBootSettings::fromArray(['version' => 1, 'wan' => ['device' => 'em0'], 'lan' => null])->lan !== null) {
	throw new RuntimeException('An explicit null LAN is a single interface.');
}
refusesSettings(['version' => 1, 'lan' => ['device' => 'em0', 'address' => '192.168.1.1', 'prefix' => 24]], 'Missing WAN.');
echo "First-boot settings passed defaults, static WAN, DHCP pool, WebUI listener, System validators and refusals.\n";
