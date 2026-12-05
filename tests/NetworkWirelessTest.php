<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Wireless: clone kind, settings rules and storage, radio and regulatory parsing, ifconfig and daemon plans, the service, scan and status, the 1.2 import. */
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\InterfaceSettingsPage;
use FreeSense\Http\Interfaces\WirelessForm;
use FreeSense\Http\Interfaces\WirelessSettingsForm;
use FreeSense\Http\Interfaces\WirelessStatusForm;
use FreeSense\Http\Interfaces\WirelessStatusPage;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\WirelessKind;
use FreeSense\Network\Wireless\RadioCapabilities;
use FreeSense\Network\Wireless\RegulatoryCatalog;
use FreeSense\Network\Wireless\WirelessCommands;
use FreeSense\Network\Wireless\WirelessDaemons;
use FreeSense\Network\Wireless\WirelessInterfaceView;
use FreeSense\Network\Wireless\WirelessScan;
use FreeSense\Network\Wireless\WirelessService;
use FreeSense\Network\Wireless\WirelessSettings;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function checkWifi(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function refuseWifi(callable $operation, string $field, string $text): void {
	try {
		$operation();
	} catch (FormError $error) {
		checkWifi(isset($error->fields[$field]) && str_contains($error->fields[$field], $text), "Wrong refusal $field: " . $error->getMessage() . json_encode($error->fields));
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}
function wipeWifi(string $dir): void {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($dir);
}

const WIFI_CHANNELS = <<<'TXT'
Channel   1 : 2412  MHz 11g ht/20  Channel  36 : 5180  MHz 11a ht/40+
Channel   2 : 2417  MHz 11g ht/20  Channel  40 : 5200  MHz 11a ht/40-
Channel   6 : 2437  MHz 11g ht/20
Channel  11 : 2462* MHz 11g
Channel  44 : 5220  MHz 11a
TXT;
const WIFI_REGDOMAIN = '<?xml version="1.0"?><regulatory-data><regulatory-domains><rd id="ETSI"><name>ETSI</name></rd><rd id="FCC"><name>FCC</name></rd></regulatory-domains>'
	. '<country-codes><country id="DK"><name>Denmark</name><rd ref="ETSI"/></country><country id="US"><name>United States</name><rd ref="FCC"/></country></country-codes></regulatory-data>';

$dir = realpath(sys_get_temp_dir()) . '/freesense-wireless-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	// Radio capabilities and the regulatory database.
	$radio = RadioCapabilities::parse(WIFI_CHANNELS);
	checkWifi($radio['standards'] === ['11a', '11b', '11g', '11na', '11ng'], json_encode($radio['standards']));
	checkWifi($radio['channels']['11'] === '2462' && $radio['channels']['36'] === '5180', json_encode($radio['channels']));
	checkWifi($radio['widths']['11ng']['1'] === ['ht/20'] && $radio['widths']['11na']['36'] === ['ht/40+'], json_encode($radio['widths']));
	$choices = RadioCapabilities::widthChoices($radio);
	sort($choices);
	checkWifi($choices === ['ht/20', 'ht/40+', 'ht/40-'], json_encode($choices));
	$regulatory = RegulatoryCatalog::parse(WIFI_REGDOMAIN);
	checkWifi($regulatory['domains'] === ['ETSI' => 'ETSI', 'FCC' => 'FCC'] && $regulatory['countries']['DK'] === ['name' => 'Denmark', 'domain' => 'ETSI'], json_encode($regulatory));
	checkWifi(RegulatoryCatalog::parse('<!DOCTYPE x [<!ENTITY a "b">]><regulatory-data/>') === null && RegulatoryCatalog::parse('<other/>') === null, 'A bad database was accepted.');

	// A configuration with an access point clone on ath0.
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<opt1><if>ath0_wlan0</if><enable/><descr>WiFi</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></opt1></interfaces>'
		. '<wireless><clone><if>ath0</if><mode>hostap</mode><descr>AP</descr><cloneif>ath0_wlan0</cloneif></clone></wireless></freesense>');
	$collector = IfconfigFixture::collector("em0: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tether 52:54:00:00:00:01\n"
		. "ath0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 2290\n\tether 52:54:00:00:00:02\n\tmedia: IEEE 802.11 Wireless Ethernet autoselect mode 11ng\n\tstatus: no carrier\n");
	$observed = $collector->collect()->devices;
	$allow = static function (): void {};
	$revision = static fn(): string => DeviceCatalog::revision($store->document());

	// The clone kind: parent and mode rules, naming, the unit.
	$kind = new WirelessKind(static fn(): array => ['ath0' => 'ath0']);
	$create = static fn(array $over) => $kind->record($over + ['if' => 'ath0', 'mode' => 'bss', 'descr' => ''], null, DeviceCatalog::records($store->document(), $kind), $store->document(), $observed);
	checkWifi($create([])['cloneif'] === 'ath0_wlan1', 'Next clone name: ' . json_encode($create([])));
	foreach ([['if' => 'em0'], ['mode' => 'mesh']] as $bad) {
		try {
			$create($bad);
			throw new RuntimeException('A bad clone was accepted.');
		} catch (FreeSense\Validation\InvalidField) {
		}
	}
	$units = $kind->units(['if' => 'ath0', 'mode' => 'hostap', 'cloneif' => 'ath0_wlan0'], $store->document(), $observed);
	$line = implode(' ', array_slice($units[0]->commands[0], 1));
	checkWifi($line === 'wlan create wlandev ath0 wlanmode hostap bssid name ath0_wlan0' && $units[0]->needs === [], $line);
	$gone = (new WirelessKind(static fn(): array => []))->units(['if' => 'ath0', 'mode' => 'bss', 'cloneif' => 'ath0_wlan0'], $store->document(), []);
	checkWifi($gone[0]->commands === null && str_contains((string)$gone[0]->pending, 'ath0'), 'A missing adapter must be pending.');
	$station = (new WirelessKind(static fn(): array => ['ath0' => 'ath0']))->units(['if' => 'ath0', 'mode' => 'bss', 'cloneif' => 'ath0_wlan1'], $store->document(), $observed);
	checkWifi(implode(' ', array_slice($station[0]->commands[0], 1)) === 'wlan create wlandev ath0 bssid name ath0_wlan1', 'Station clone words.');

	// Clone commands through the page forms (the observed 802.11 medium makes ath0 an adapter).
	WirelessForm::Create->execute($store, ['revision' => $revision(), 'if' => 'ath0', 'mode' => 'adhoc', 'descr' => 'Mesh'], $allow, $collector);
	checkWifi(str_contains($store->read(), '<cloneif>ath0_wlan1</cloneif>'), $store->read());
	refuseWifi(fn() => WirelessForm::Remove->execute($store, ['revision' => $revision(), 'id' => '0'], $allow, $collector), 'id', 'used by');
	WirelessForm::Remove->execute($store, ['revision' => $revision(), 'id' => '1'], $allow, $collector);
	checkWifi(!str_contains($store->read(), 'ath0_wlan1'), 'The unused clone was not removed.');

	// Settings: defaults, rules, storage, secrets.
	$doc = $store->document();
	$opt1 = $doc->getElementsByTagName('opt1')->item(0);
	checkWifi(WirelessSettings::isWireless($doc, $opt1) && WirelessSettings::deviceOf($opt1) === 'ath0_wlan0' && WirelessSettings::radioOf('ath0_wlan0') === 'ath0', 'Wireless detection.');
	$defaults = WirelessSettings::effective($doc, $opt1);
	checkWifi($defaults['mode'] === 'hostap' && $defaults['standard'] === '11ng' && $defaults['channel'] === '0' && $defaults['wpa_mode'] === '2', json_encode($defaults));
	$form = array_diff_key($defaults, ['passphrase' => 1]) + ['passphrase' => ''];
	$form = ['ssid' => 'Office', 'channel' => '6', 'wme_enable' => true, 'wpa_enable' => true, 'passphrase' => 'correct horse', 'persistcommonwireless' => false] + $form;
	$ok = static fn(array $over, ?array $caps = null) => WirelessSettings::validate($doc, $over + $form, $defaults, $caps, $regulatory);
	foreach ([
		[['ssid' => ''], 'ssid', 'SSID must be specified'], [['ssid' => str_repeat('a', 33)], 'ssid', 'at most 32'], [['channel' => '0'], 'channel', 'specific channel'],
		[['channel' => '99x'], 'channel', 'Invalid channel'], [['standard' => '11a', 'channel' => '6'], 'channel', '802.11a'], [['standard' => '11g', 'channel' => '36'], 'channel', '802.11b or 802.11g'],
		[['standard' => '11g', 'channel_width' => 'ht/20'], 'channel_width', 'only supported by 802.11n'], [['wme_enable' => false], 'wme_enable', 'WME'],
		[['passphrase' => 'short'], 'passphrase', '8 and 63'], [['wpa_group_rekey' => '5000', 'wpa_gmk_rekey' => '60'], 'wpa_gmk_rekey', 'greater'],
		[['auth_server_addr' => 'bad host!'], 'auth_server_addr', 'IP address or hostname'], [['auth_server_port' => '70000'], 'auth_server_port', 'port'],
		[['regcountry' => 'ZZ'], 'regcountry', 'country'], [['mode' => 'mesh'], 'mode', 'mode'],
	] as [$over, $field, $text]) {
		try {
			$ok($over);
			throw new RuntimeException("Expected a refusal of $field.");
		} catch (FreeSense\Validation\InvalidField $error) {
			checkWifi($error->field === $field && str_contains($error->getMessage(), $text), "Refusal of $field: " . $error->field . ' ' . $error->getMessage());
		}
	}
	try {
		$ok([], ['standards' => ['11b', '11g'], 'channels' => ['1' => '2412'], 'widths' => []]);
		throw new RuntimeException('A channel the radio lacks was accepted.');
	} catch (FreeSense\Validation\InvalidField $error) {
		checkWifi($error->field === 'standard', $error->field);
	}
	$clean = $ok(['regcountry' => 'DK', 'regdomain' => 'FCC']);
	checkWifi($clean['regdomain'] === 'ETSI', 'A country decides the domain.');
	WirelessSettings::write($doc, $opt1, $ok(['hidessid_enable' => true]));
	$read = WirelessSettings::read($doc, $opt1);
	checkWifi($read['ssid'] === 'Office' && $read['hidessid_enable'] === true && $read['passphraseStored'] === true && !array_key_exists('passphrase', $read), json_encode($read));
	checkWifi(!str_contains(json_encode($read), 'correct horse'), 'A secret was returned.');
	$eff = WirelessSettings::effective($doc, $opt1);
	checkWifi($eff['passphrase'] === 'correct horse', 'The passphrase is kept in the element.');
	$keep = WirelessSettings::validate($doc, ['passphrase' => ''] + $form, $eff, null, $regulatory);
	WirelessSettings::write($doc, $opt1, $keep);
	checkWifi(WirelessSettings::effective($doc, $opt1)['passphrase'] === 'correct horse', 'An empty passphrase must keep the stored one.');

	// ifconfig words, regulatory and sysctl plans.
	$v = WirelessSettings::effective($doc, $opt1);
	$words = implode(' ', WirelessCommands::settings($v, 'ath0'));
	checkWifi(str_contains($words, 'ssid Office') && str_contains($words, 'channel 6') && str_contains($words, 'mode 11ng') && str_contains($words, 'hidessid'), $words);
	checkWifi(WirelessCommands::antennas(['diversity' => '1', 'txantenna' => '', 'rxantenna' => '2'], 'ath0') === ['dev.ath.0.diversity' => '1', 'dev.ath.0.rxantenna' => '2'], 'Antenna sysctls.');
	checkWifi(WirelessCommands::distance('ath0', 300) === ['dev.ath.0.slottime' => '11', 'dev.ath.0.acktimeout' => '50', 'dev.ath.0.ctstimeout' => '50'] && WirelessCommands::distance('ath0', 0) === [], 'Distance timers.');

	// Daemon configurations carry the saved secrets in the files, never on a command line.
	checkWifi(WirelessDaemons::kind($v) === 'hostapd' && WirelessDaemons::kind(['mode' => 'bss', 'wpa_enable' => true] + $v) === 'wpa_supplicant'
		&& WirelessDaemons::kind(['wpa_enable' => false] + $v) === null, 'Daemon choice.');
	$hostapd = WirelessDaemons::hostapd($v, 'ath0_wlan0', '/var/run/x.dump');
	checkWifi(str_contains($hostapd, 'interface=ath0_wlan0') && str_contains($hostapd, 'ssid2=' . bin2hex('Office')) && str_contains($hostapd, 'wpa=2')
		&& str_contains($hostapd, 'wpa_psk=' . WirelessDaemons::psk('correct horse', 'Office')), $hostapd);
	$supplicant = WirelessDaemons::supplicant(['mode' => 'bss'] + $v, ['ca' => null, 'cert' => null, 'key' => null]);
	checkWifi(str_contains($supplicant, 'ssid=' . bin2hex('Office')) && str_contains($supplicant, 'key_mgmt=WPA-PSK') && str_contains($supplicant, 'psk='), $supplicant);

	// The service: plans, digests, daemons, cleanup.
	$store->save((string)$doc->saveXML());
	$wifiDir = $dir . '/run';
	$ran = [];
	$exists = true;
	$daemonExit = 0;
	$command = static function (array $argv) use (&$ran, &$exists, &$daemonExit): CommandOutput {
		$ran[] = implode(' ', $argv);
		if ($argv[0] === '/usr/sbin/hostapd') return new CommandOutput($daemonExit, '');
		if ($argv[0] === '/sbin/ifconfig' && count($argv) === 2) {
			return new CommandOutput($exists ? 0 : 1, "{$argv[1]}: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n");
		}
		return new CommandOutput(0, '');
	};
	$service = new WirelessService($command, $wifiDir, static function (int $seconds): void {}, ['hostapd' => '/usr/sbin/hostapd', 'wpa_supplicant' => '/usr/sbin/wpa_supplicant']);
	$result = $service->apply($store->document());
	checkWifi($result['applied'] === ['ath0_wlan0'] && $result['failed'] === [], json_encode($result));
	$ifconfigLines = array_values(array_filter($ran, static fn(string $line): bool => str_starts_with($line, '/sbin/ifconfig ath0_wlan0 ')));
	checkWifi(in_array('/sbin/ifconfig ath0_wlan0 mode 11ng', $ifconfigLines, true) && in_array('/sbin/ifconfig ath0_wlan0 up', $ifconfigLines, true), implode("\n", $ran));
	checkWifi(in_array('/usr/sbin/hostapd -B -P ' . $wifiDir . '/hostapd_ath0_wlan0.pid ' . $wifiDir . '/hostapd_ath0_wlan0.conf', $ran, true), implode("\n", $ran));
	checkWifi((fileperms($wifiDir . '/hostapd_ath0_wlan0.conf') & 0777) === 0600 && str_contains((string)file_get_contents($wifiDir . '/hostapd_ath0_wlan0.conf'), 'wpa_psk='), 'The hostapd file is private.');
	$ran = [];
	checkWifi($service->apply($store->document())['applied'] === [] && $ran === [], 'Unchanged plans are skipped: ' . implode(';', $ran));
	$ran = [];
	checkWifi($service->apply($store->document(), null, true)['applied'] === ['ath0_wlan0'], 'Force reapplies.');
	$pidFile = $wifiDir . '/hostapd_ath0_wlan0.pid';
	file_put_contents($pidFile, "1234\n");
	$ran = [];
	$service->apply($store->document(), null, true);
	$expected = preg_quote('/usr/sbin/hostapd -B -P ' . $pidFile . ' ' . $wifiDir . '/hostapd_ath0_wlan0.conf');
	checkWifi(in_array('/bin/pkill -F ' . $pidFile . ' -f -x ' . $expected, $ran, true), 'A stale PID alone cannot identify a radio daemon.');
	$daemonExit = 1;
	$failure = $service->apply($store->document(), null, true);
	checkWifi(isset($failure['failed']['ath0_wlan0']) && $failure['applied'] === [] && end($ran) === '/sbin/ifconfig ath0_wlan0 down',
		'Failed authentication daemon activation takes the interface down.');
	$daemonExit = 0;
	checkWifi($service->apply($store->document())['applied'] === ['ath0_wlan0'], 'An interrupted plan is retried without force.');
	$invalid = $store->document();
	$pairwise = (new DOMXPath($invalid))->query('//opt1/wireless/wpa/wpa_pairwise')->item(0);
	if ($pairwise === null) {
		$pairwise = (new DOMXPath($invalid))->query('//opt1/wireless/wpa')->item(0)->appendChild($invalid->createElement('wpa_pairwise'));
	}
	$pairwise->textContent = "CCMP\ninvalid";
	$ran = [];
	$refused = $service->apply($invalid, null, true);
	checkWifi(isset($refused['failed']['ath0_wlan0']) && $ran === [], 'Invalid saved daemon settings must fail before native calls.');
	$exists = false;
	$ran = [];
	$missing = $service->apply($store->document(), ['ath0_wlan0'], true);
	checkWifi(isset($missing['failed']['ath0_wlan0']) && str_contains($missing['failed']['ath0_wlan0'], 'does not exist'), json_encode($missing));
	$exists = true;

	// The form that saves the settings: revision, secrets, mode follows to the clone, receipt.
	$view = new WirelessInterfaceView(static function (array $argv): CommandOutput {
		return str_contains(implode(' ', $argv), 'list chan') ? new CommandOutput(0, WIFI_CHANNELS) : new CommandOutput(1, '');
	}, $dir . '/regdomain.xml');
	file_put_contents($dir . '/regdomain.xml', WIFI_REGDOMAIN);
	$page = (new InterfaceSettingsPage($collector, $view))->read($store, $store->document(), '/api/v1/interfaces/settings', ['if' => 'opt1']);
	$data = $page->jsonBody()['data'] ?? [];
	checkWifi(isset($data['wireless']) && $data['wireless']['capabilities']['present'] === true && !str_contains(json_encode($data['wireless']), 'correct horse'), 'The page offers the wireless data without secrets.');
	checkWifi($data['wireless']['regulatory']['countries']['DK'] === 'Denmark', 'Regulatory lists.');
	$wan = (new InterfaceSettingsPage($collector, $view))->read($store, $store->document(), '/api/v1/interfaces/settings', ['if' => 'wan']);
	checkWifi(!isset($wan->jsonBody()['data']['wireless']), 'A wired interface carries no wireless data.');
	$current = static function () use ($store): array {
		$document = $store->document();
		return WirelessSettings::effective($document, $document->getElementsByTagName('opt1')->item(0));
	};
	$revisionOf = static function () use ($store): string {
		$document = $store->document();
		return WirelessInterfaceView::revision($document, $document->getElementsByTagName('opt1')->item(0));
	};
	$values = static fn(array $over): array => ['revision' => $revisionOf(), 'role' => 'opt1', 'passphrase' => '', 'wpa_eap_inner_password' => '', 'auth_server_shared_secret' => '',
		'auth_server_shared_secret2' => ''] + $over + array_diff_key($current(), ['passphrase' => 1, 'wpa_eap_inner_password' => 1, 'auth_server_shared_secret' => 1,
		'auth_server_shared_secret2' => 1, 'debug_mode' => 1]);
	$send = static fn(array $over) => WirelessSettingsForm::Save->execute($store, $values($over), $allow, null, $service, $view, $dir . '/regdomain.xml');
	refuseWifi(fn() => $send(['channel' => '0']), 'channel', 'specific channel');
	refuseWifi(fn() => $send(['regcountry' => 'ZZ']), 'regcountry', 'country');
	try {
		WirelessSettingsForm::Save->execute($store, ['revision' => str_repeat('0', 64)] + $values([]), $allow, null, $service, $view, $dir . '/regdomain.xml');
		throw new RuntimeException('A stale revision was accepted.');
	} catch (FormError $error) {
		checkWifi($error->status === 409, 'Stale revision status ' . $error->status);
	}
	$receipt = $send(['ssid' => 'Office2', 'hidessid_enable' => false]);
	checkWifi(str_contains($store->read(), '<ssid>Office2</ssid>') && isset($receipt['revision']) && ($receipt['native'] ?? '') === 'current', json_encode($receipt));
	checkWifi(str_contains($store->read(), 'correct horse') || str_contains($store->read(), '<passphrase>'), 'The passphrase stays when the field is empty.');
	$ran = [];
	$send(['mode' => 'adhoc', 'wpa_enable' => false]);
	checkWifi(DeviceCatalog::records($store->document(), new WirelessKind(static fn(): array => ['ath0' => 'ath0']))[0]['mode'] === 'adhoc', 'The mode follows to the clone record.');
	$page = (new InterfaceSettingsPage($collector, $view))->read($store, $store->document(), '/api/v1/interfaces/settings', ['if' => 'opt1']);
	checkWifi($page->jsonBody()['data']['wireless']['values']['mode'] === 'adhoc', 'The page shows the saved mode.');
	$send(['mode' => 'hostap', 'wpa_enable' => true]);
	refuseWifi(fn() => WirelessSettingsForm::Save->execute($store, ['role' => 'wan'] + $values([]), $allow, null, $service, $view), 'role', 'not wireless');

	// Scan and status.
	$scanText = "SSID/MESH ID                    BSSID              CHAN RATE    S:N   INT CAPS\n"
		. "Home Net                        00:11:22:33:44:55    1   54M -70:-95  100 EPS  RSN WME\n"
		. "other                           AA:BB:CC:DD:EE:FF   36  130M -50:-95  100 EP   WPA\n";
	$staText = "ADDR               AID CHAN TXRATE RXRATE RSSI IDLE  TXSEQ  RXSEQ CAPS        FLAG\n00:11:22:33:44:55    1    6    54M    48M   40    5      3      9 EPS         Pu\n";
	$aps = WirelessScan::parseScan($scanText);
	checkWifi(count($aps) === 2 && $aps[0]['ssid'] === 'Home Net' && $aps[0]['channel'] === '1' && $aps[0]['rssi'] === '-70:-95' && $aps[0]['capabilities'] === 'EPS RSN WME'
		&& $aps[1]['bssid'] === 'aa:bb:cc:dd:ee:ff', json_encode($aps));
	$stations = WirelessScan::parseStations($staText);
	checkWifi(count($stations) === 1 && $stations[0]['rate'] === '54M / 48M' && $stations[0]['flags'] === 'Pu' && $stations[0]['aid'] === '1', json_encode($stations));
	checkWifi(WirelessScan::parseScan("junk\n\x01 bad line") === [], 'Garbage must not produce rows.');
	$scanRan = [];
	$fake = new WirelessScan(static function (array $argv) use (&$scanRan, $scanText, $staText): CommandOutput {
		$scanRan[] = implode(' ', $argv);
		return new CommandOutput(0, in_array('scan', $argv, true) && in_array('list', $argv, true) ? $scanText : (in_array('sta', $argv, true) ? $staText : ''));
	});
	$status = (new WirelessStatusPage($fake))->read($store, $store->document(), WirelessStatusForm::PATH, []);
	$row = $status->jsonBody()['data']['interfaces'][0] ?? [];
	checkWifi($row['role'] === 'opt1' && $row['device'] === 'ath0_wlan0' && count($row['aps']) === 2 && count($row['stations']) === 1 && !str_contains(json_encode($status->jsonBody()), 'correct horse'), json_encode($status->jsonBody()));
	checkWifi((new WirelessStatusPage($fake))->read($store, $store->document(), WirelessStatusForm::PATH, ['if' => 'wan'])->jsonBody()['error']['code'] === 'not_found', 'A wired interface has no wireless status.');
	checkWifi((new WirelessStatusPage($fake))->read($store, $store->document(), WirelessStatusForm::PATH, ['if' => 'x;y'])->jsonBody()['error']['code'] === 'not_found', 'A bad interface name is refused.');
	$scanRan = [];
	$receipt = WirelessStatusForm::Rescan->execute($store, ['role' => 'opt1'], $allow, $fake);
	checkWifi($scanRan === ['/usr/sbin/daemon -f /sbin/ifconfig ath0_wlan0 scan'] && isset($receipt['message']), implode(';', $scanRan));
	refuseWifi(fn() => WirelessStatusForm::Rescan->execute($store, ['role' => 'wan'], $allow, $fake), 'role', 'not wireless');
	try {
		$fake->rescan('bad name');
		throw new RuntimeException('A bad device name was accepted.');
	} catch (RuntimeException $error) {
		checkWifi(str_contains($error->getMessage(), 'Invalid'), $error->getMessage());
	}

	// The 1.2 import: clone, settings of an interface on a clone, a directly assigned adapter, persisted common settings.
	$legacy = '<?xml version="1.0"?><freesense><version>24.0</version><system/><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<lan><if>ath0_wlan0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><wireless><mode>hostap</mode><ssid>Office</ssid><channel>6</channel><standard>11ng</standard>'
		. '<wme><enable/></wme><wpa><enable/><wpa_mode>2</wpa_mode><wpa_key_mgmt>WPA-PSK</wpa_key_mgmt><wpa_pairwise>CCMP</wpa_pairwise><passphrase>correct horse</passphrase></wpa></wireless></lan>'
		. '<opt1><if>ath1</if><enable/><ipaddr>192.0.3.1</ipaddr><subnet>24</subnet><wireless><mode>bss</mode><ssid>Uplink</ssid><channel>0</channel><standard>11g</standard>'
		. '<wpa><enable/><wpa_key_mgmt>WPA-PSK</wpa_key_mgmt><passphrase>short</passphrase></wpa></wireless></opt1></interfaces>'
		. '<wireless><clone><if>ath0</if><mode>hostap</mode><descr></descr><cloneif>ath0_wlan0</cloneif></clone>'
		. '<interfaces><ath0><standard>11ng</standard><regdomain>ETSI</regdomain><regcountry>DK</regcountry></ath0></interfaces></wireless></freesense>';
	$result = ConfigurationImporter12::analyse($legacy);
	$xml = $result['xml'];
	checkWifi(str_contains($xml, '<cloneif>ath0_wlan0</cloneif>') && str_contains($xml, '<ssid>Office</ssid>'), $xml);
	checkWifi(str_contains($xml, '<cloneif>ath1_wlan0</cloneif>') && str_contains($xml, '<if>ath1_wlan0</if>'), 'A directly assigned adapter gets its clone: ' . $xml);
	checkWifi(str_contains($xml, '<regcountry>DK</regcountry>'), 'The persisted common settings are carried.');
	$report = implode("\n", [...$result['report']['unsupported'], ...$result['report']['notes']]);
	checkWifi(str_contains($report, 'passphrase') || str_contains($report, 'WPA Passphrase') || str_contains($report, 'wireless settings are not applied'), 'A bad passphrase must be reported: ' . $report);
	checkWifi(str_contains($report, 'ath1_wlan0'), 'The synthesized clone must be named in the report: ' . $report);
	checkWifi(!str_contains(implode("\n", $result['report']['unsupported']), 'Wireless interface'), 'The wireless section is no longer unsupported.');
	echo "Wireless tests passed.\n";
} finally {
	wipeWifi($dir);
}
