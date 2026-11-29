<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Wake-on-LAN: devices, magic packet, broadcast address and the commands. Packets go to a recorder, never to a network. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\WakeOnLan\WakeOnLanForm;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\WakeOnLan\MagicPacket;
use FreeSense\WakeOnLan\WakeDevices;
use FreeSense\WakeOnLan\Waker;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function wolCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$xml = '<?xml version="1.0"?><freesense format="2.0"><interfaces><lan><enable/><if>em1</if><descr>Office</descr><ipaddr>192.168.1.1</ipaddr>'
	. '<subnet>24</subnet></lan><opt1><enable/><if>em2</if><ipaddr>10.1.0.1</ipaddr><subnet>20</subnet></opt1></interfaces>'
	. '<wol><wolentry><interface>lan</interface><mac>00:11:22:33:44:55</mac><descr>Zeta</descr></wolentry></wol></freesense>';

$payload = MagicPacket::payload('00:11:22:33:44:55');
wolCheck(strlen($payload) === 102 && str_starts_with($payload, "\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55")
	&& substr($payload, -6) === "\x00\x11\x22\x33\x44\x55", 'The magic packet.');
wolCheck(MagicPacket::broadcast('192.168.1.1', 24) === '192.168.1.255' && MagicPacket::broadcast('10.1.0.1', 20) === '10.1.15.255', 'Broadcast.');

$directory = sys_get_temp_dir() . '/fs-wol-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$store = new ConfigurationStore($directory);
$store->initialize();
$store->save($xml);
$allow = static fn(DOMDocument $document): null => null;
$revision = static fn(): string => WakeDevices::revision($store->document());
WakeOnLanForm::Save->execute($store, ['revision' => $revision(), 'interface' => 'opt1', 'mac' => 'AA-BB-CC-DD-EE-FF', 'descr' => 'Alpha'], $allow);
$all = WakeDevices::all($store->document());
wolCheck($all[0]['descr'] === 'Alpha' && $all[0]['mac'] === 'aa:bb:cc:dd:ee:ff' && $all[1]['descr'] === 'Zeta', 'Normalized and sorted by description.');
foreach ([['mac', ['interface' => 'lan', 'mac' => '00:11:22:33:44:55']], ['mac', ['interface' => 'lan', 'mac' => 'nope']],
	['interface', ['interface' => 'opt9', 'mac' => '00:11:22:33:44:66']]] as [$field, $values]) {
	try {
		WakeOnLanForm::Save->execute($store, ['revision' => $revision(), 'descr' => ''] + $values, $allow);
		wolCheck(false, "Expected a refusal of $field.");
	} catch (FormError $error) {
		wolCheck($error->status === 422 && isset($error->fields[$field]), "Refusal beside $field: " . $error->getMessage());
	}
}

$sent = [];
$waker = new Waker(static fn(): InterfaceSnapshot => InterfaceSnapshot::fromRows([['name' => 'em1', 'flags' => ['UP'],
	'addresses' => [['family' => 'inet', 'address' => '192.168.1.5', 'prefix' => 32], ['family' => 'inet', 'address' => '192.168.1.1', 'prefix' => 24]]]]),
	static function (string $address, int $port, string $data) use (&$sent): bool {
		$sent[] = [$address, $port, strlen($data)];
		return true;
	});
$answer = WakeOnLanForm::Wake->execute($store, ['interface' => 'lan', 'mac' => '00-11-22-33-44-55'], $allow, $waker);
wolCheck($sent === [['192.168.1.255', 40000, 102]] && str_contains($answer['message'], '00:11:22:33:44:55'), 'Sent to the subnet broadcast.');
try {
	WakeOnLanForm::WakeAll->execute($store, ['revision' => $revision()], $allow, $waker);
	wolCheck(false, 'The device on an interface without address must be named.');
} catch (FormError $error) {
	wolCheck(str_contains($error->getMessage(), 'Sent 1 magic packets') && str_contains($error->getMessage(), 'Alpha'), $error->getMessage());
}
WakeOnLanForm::Remove->execute($store, ['revision' => $revision(), 'index' => 0], $allow);
$answer = WakeOnLanForm::WakeAll->execute($store, ['revision' => $revision()], $allow, $waker);
wolCheck(count($sent) === 3 && $answer['message'] === 'Sent magic packet to all 1 devices.', 'Wake all.');
$schema = WakeOnLanForm::Save->schema(ConfigurationDocument::parse($xml));
wolCheck($schema['fields']['interface']['choices'] === ['lan', 'opt1'] && $schema['choiceLabels']['interface']['lan'] === 'Office', 'Interface choices.');
array_map('unlink', glob("$directory/{,.}*[!.]*", GLOB_BRACE) ?: []);
echo "Wake-on-LAN tests passed.\n";
