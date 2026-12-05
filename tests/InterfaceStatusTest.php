<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Interfaces: the page read, the DHCPv4 lease actions and the PPP action refusals.
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Interfaces\InterfaceStatusForm;
use FreeSense\Http\Interfaces\InterfaceStatusPage;
use FreeSense\Network\Interfaces\Dhcp4ClientConfig;
use FreeSense\Network\Interfaces\Dhcp4ClientControl;
use FreeSense\Network\Interfaces\InterfaceAssignment;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Nic\NicStatus;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function ifok(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }
function isThrows(callable $call, string $class): Throwable {
	try { $call(); } catch (Throwable $error) { ifok($error instanceof $class, 'Unexpected ' . $error::class . ': ' . $error->getMessage()); return $error; }
	throw new RuntimeException("Expected $class");
}
function rmTree(string $directory): void {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($directory);
}

$xml = '<freesense format="2.0"><interfaces>'
	. '<wan><enable/><descr>WAN</descr><if>igc0</if><ipaddr>dhcp</ipaddr></wan>'
	. '<lan><enable/><descr>LAN</descr><if>igc1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '</interfaces></freesense>';
$base = realpath(sys_get_temp_dir()) . '/fs-iface-status-' . bin2hex(random_bytes(8));
mkdir($base . '/store', 0700, true);
mkdir($base . '/leases', 0700);
mkdir($base . '/clients', 0700);
try {
	$store = new ConfigurationStore($base . '/store');
	$store->initialize();
	$store->save($xml);
	$authorize = static fn(): null => null;

	// 1. The page lists every enabled interface with the detail fields.
	$text = file_get_contents(__DIR__ . '/fixtures/interfaces.txt');
	$collector = IfconfigFixture::collector(static fn(): string => $text);
	$assignments = [];
	foreach (json_decode(file_get_contents(__DIR__ . '/fixtures/assignments.json'), true, flags: JSON_THROW_ON_ERROR) as $id => $fields) {
		$assignments[$id] = InterfaceAssignment::fromConfig($id, $fields, $fields['device'] ?? $fields['if']);
	}
	$service = new NicStatus($assignments, $collector, static fn(): array => [], static fn(): array => ['dhcplink' => 'up', 'inbytespass' => '5'],
		new FreeSense\Network\Dhcp6\Dhcp6Lease($base . '/none'));
	ifok($service->names() === array_keys($assignments), 'The names follow the assignments.');
	$page = new InterfaceStatusPage(static fn(): NicStatus => $service);
	$response = $page->read($store, $store->document(), InterfaceStatusForm::PATH);
	$data = $response->jsonBody()['data'];
	ifok($response->packet()['status'] === 200 && count($data['interfaces']) === count($assignments) && isset($data['time']), 'The page answers with every interface.');
	ifok(array_column($data['interfaces'], 'name') === array_keys($assignments) && array_key_exists('in_errors', $data['interfaces'][0]['counters'])
		&& array_key_exists('collisions', $data['interfaces'][0]['counters']) && $data['interfaces'][0]['dhcp_running'] === true, 'Counters and DHCP state are present.');

	// 2. Release, renew and relinquish run the stock tools for a DHCP interface only.
	$ran = [];
	$exit = 0;
	$running = true;
	$command = static function (array $argv) use (&$ran, &$exit, &$running): CommandOutput {
		$ran[] = $argv;
		return new CommandOutput(($argv[1] ?? '') === 'dhclient' && ($argv[2] ?? '') === 'onestatus' ? ($running ? 0 : 1) : $exit, '');
	};
	$control = new Dhcp4ClientControl($collector, $command, new Dhcp4ClientConfig($base . '/clients'), $base . '/leases');
	$doc = $store->document();
	file_put_contents($base . '/leases/dhclient.leases.igc0', "lease {\n  interface \"igc0\";\n  fixed-address 203.0.113.10;\n}\n");
	$control->release($doc, 'wan');
	ifok($ran === [['/usr/sbin/service', 'dhclient', 'onestatus', 'igc0'], ['/usr/sbin/service', 'dhclient', 'onestop', 'igc0'], ['/sbin/ifconfig', 'igc0', 'inet', '203.0.113.10', '-alias']], 'Ordinary Release stops the client and drops only its leased address.');
	$ran = [];
	$control->renew($doc, 'wan');
	ifok($ran[0] === ['/usr/sbin/service', 'dhclient', 'onestatus', 'igc0'] && $ran[1] === ['/usr/sbin/service', 'dhclient', 'onestop', 'igc0']
		&& end($ran) === ['/sbin/dhclient', '-b', 'igc0'], 'Renew restarts the client.');
	$ran = [];
	$control->relinquish($doc, 'wan');
	ifok(!file_exists($base . '/leases/dhclient.leases.igc0') && $ran[0] === ['/sbin/dhclient', '-r', 'igc0'], 'Relinquish also removes the stored lease.');
	foreach (['lan', 'opt9', 'wan; reboot'] as $role) {
		isThrows(fn() => $control->renew($doc, $role), InvalidArgumentException::class);
	}
	$exit = 1;
	isThrows(fn() => $control->release($doc, 'wan'), RuntimeException::class);
	$exit = 0;

	// 3. The commands: schema, validation, error mapping, grant before the tools.
	$input = static fn(InterfaceStatusForm $form, array $body): array => FormInput::read(['CONTENT_TYPE' => 'application/json',
		'CONTENT_LENGTH' => (string)strlen(json_encode($body))], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
	ifok(isset(InterfaceStatusForm::Release->schema()['confirmation']) && !isset(InterfaceStatusForm::Renew->schema()['confirmation']), 'Destructive actions ask first.');
	ifok(InterfaceStatusForm::Connect->path() === '/api/v1/status/interfaces/connect', 'Command path.');
	$ran = [];
	$renew = InterfaceStatusForm::Renew->execute($store, $input(InterfaceStatusForm::Renew, ['role' => 'wan']), $authorize, static fn(): Dhcp4ClientControl => $control);
	ifok($renew['message'] !== '' && $ran !== [], 'Renew through the command.');
	$error = isThrows(fn() => InterfaceStatusForm::Renew->execute($store, ['role' => 'lan'], $authorize, static fn(): Dhcp4ClientControl => $control), FormError::class);
	ifok($error->status === 422 && isset($error->fields['role']), 'A static interface is refused.');
	$error = isThrows(fn() => InterfaceStatusForm::Disconnect->execute($store, ['role' => 'wan'], $authorize, static fn(): Dhcp4ClientControl => $control), FormError::class);
	ifok($error->status === 422, 'An interface without a PPP link cannot be disconnected.');
	$ran = [];
	isThrows(fn() => InterfaceStatusForm::Release->execute($store, ['role' => 'wan'], static function (): void { throw new RuntimeException('denied'); },
		static fn(): Dhcp4ClientControl => $control), RuntimeException::class);
	ifok($ran === [], 'A refused grant runs nothing.');
	$exit = 1;
	$error = isThrows(fn() => InterfaceStatusForm::Release->execute($store, ['role' => 'wan'], $authorize, static fn(): Dhcp4ClientControl => $control), FormError::class);
	ifok($error->status === 409, 'A failing client is reported.');
	foreach (['', 'wan x', str_repeat('a', 40)] as $role) {
		isThrows(fn() => $input(InterfaceStatusForm::Renew, ['role' => $role]), FormError::class);
	}
} finally {
	rmTree($base);
}
echo "interface status ok\n";
