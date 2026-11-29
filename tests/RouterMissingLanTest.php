<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * A router whose LAN card is missing, or whose configuration lost the LAN without the operator choosing a single-interface
 * appliance, opens nothing on the WAN: boot changes no configuration and ends closed, recoverable from the console.
 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\BootGuard;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Management\WebUiSettings;
use FreeSense\Management\WebUiState;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\ShiftedDeviceNames;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

const SYSTEM = '<system><hostname>fs</hostname><ssh><enable>enabled</enable></ssh><group><name>admins</name><member>0</member></group>'
	. '<user><name>admin</name><uid>0</uid><bcrypt-hash>$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234</bcrypt-hash></user></system>';
const WAN = '<wan><enable/><if>em1</if><ipaddr>192.168.100.2</ipaddr><subnet>24</subnet><upstream4>192.168.100.1</upstream4></wan>';
const LAN = '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>';

function check(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

/** No rule of any kind passes traffic in on the WAN device. */
function closed(string $rules): bool {
	return !preg_match('/^pass in\b[^\n]*\bon em1\b/m', $rules);
}

$dir = sys_get_temp_dir() . '/freesense-missing-lan-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0">' . SYSTEM . '<interfaces>' . WAN . LAN . '</interfaces><lan_webui><mode>enabled</mode></lan_webui></freesense>');
	$kernel = new TestPacketFilter();
	$service = new PolicyActivation($store, new ActivationJournal($dir), $kernel);
	check((new DefaultPolicy($store, $service))->ensure()['state'] === 'confirmed', 'Router baseline.');
	$saved = $store->read();

	// The LAN card is gone at boot: the LAN address cannot be applied and nothing rewrites the configuration.
	$onlyWan = IfconfigFixture::collector("em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n");
	try {
		(new LanAddress($store, $onlyWan))->apply();
		throw new LogicException('The absent LAN was applied.');
	} catch (RuntimeException) {
	}
	// The kernel refuses what names the absent card; the boot guard ends in the fail-closed fallback.
	$kernel->reset();
	$kernel->fault = 'refuse';
	$loaded = '';
	$fallback = new FallbackFirewall($dir, static function (string $rules) use ($kernel, &$loaded): void {
		$loaded = $rules;
		$kernel->native = ['enabled' => true, 'empty' => false, 'filter_sha256' => hash('sha256', $rules), 'nat_sha256' => hash('sha256', '')];
	}, static fn(): array => $kernel->native);
	$guard = (new BootGuard($store, $service, $fallback, static function (): void {}))->ensure();
	$doc = $store->document();
	check($store->read() === $saved && !ApplianceTopology::of($doc)->single && ApplianceTopology::of($doc)->managementRole === 'lan',
		'Boot changed the configuration or the appliance type.');
	check($guard['state'] === 'fallback' && closed($loaded) && str_contains($loaded, 'on em0 '), $loaded);
	check(closed(SavedCandidate::fromDocument($doc)->text) && ManagementPermit::fromDocument($doc)->input['device'] === 'em0'
		&& WebUiSettings::resolve($doc)->device === 'em0', 'Management moved off the LAN.');

	// A card of the same driver is gone and the WAN card now carries the LAN's name (em0): nothing passes at all.
	$store->save($saved);
	foreach ([['em0'], ['lo0', 'em0', 'igb0']] as $present) {
		$kernel->reset();
		$kernel->fault = '';
		$loaded = '';
		$result = (new BootGuard($store, $service, $fallback, static function (): void {}, static fn(): array => $present))->ensure();
		check($result['state'] === 'fallback' && $loaded === "block drop log all\npass quick on lo0 all\n" && str_contains($result['message'], 'console'),
			$result['state'] . "\n" . $loaded);
	}
	$doc = $store->document();
	// A missing card of another driver, or one numbered below the LAN, cannot have moved the LAN's name.
	check(!ShiftedDeviceNames::affects($doc, ['em0', 'em1']) && ShiftedDeviceNames::affects($doc, ['em0'])
		&& !ShiftedDeviceNames::affects($doc, ['em1']), 'Shift detection.');
	$mixed = new DOMDocument();
	$mixed->loadXML(str_replace('<if>em1</if>', '<if>igb0</if>', $saved));
	check(!ShiftedDeviceNames::affects($mixed, ['em0']), 'Another driver must not close LAN management.');

	// The LAN is missing from the configuration, without the explicit single-interface choice: closed everywhere.
	foreach ([WAN, str_replace(['192.168.100.2</ipaddr><subnet>24</subnet>', '<upstream4>192.168.100.1</upstream4>'],
		['dhcp</ipaddr>', '<upstream4>dhcp</upstream4>'], WAN)] as $wan) {
		$store->save('<freesense format="2.0">' . SYSTEM . '<interfaces>' . $wan . '</interfaces><lan_webui><mode>enabled</mode></lan_webui></freesense>');
		$doc = $store->document();
		check(!ApplianceTopology::of($doc)->single && ApplianceTopology::of($doc)->managementRole === null, 'An unchosen WAN-only is single.');
		check(WebUiSettings::resolve($doc)->state === WebUiState::LanUnassigned && ManagementPermit::fromDocument($doc) === null
			&& WebUiSettings::shellBinding($doc) === null, 'Management follows a lone WAN.');
		check(FallbackFirewall::rules($doc) === "block drop log all\npass quick on lo0 all\n", FallbackFirewall::rules($doc));
		$kernel->reset();
		$kernel->fault = '';
		check((new DefaultPolicy($store, $service))->ensure()['state'] === 'waiting' && !$kernel->native['enabled'], 'A default policy opened.');
		$result = (new BootGuard($store, $service, $fallback, static function (): void {}))->ensure();
		check($result['state'] === 'fallback' && closed($loaded) && !str_contains($loaded, 'pass in'), $result['state'] . "\n" . $loaded);
	}
	echo "A missing LAN opens nothing on the WAN: absent card, lost assignment, permit, listener, SSH and fallback checks passed.\n";
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) {
			unlink($entry);
		}
	}
	@rmdir($dir);
}
