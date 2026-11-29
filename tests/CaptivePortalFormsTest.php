<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalFiles;
use FreeSense\CaptivePortal\ZoneSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\CaptivePortal\ConfigurationForm;
use FreeSense\Http\CaptivePortal\HaForm;
use FreeSense\Http\CaptivePortal\AllowedHostnameForm;
use FreeSense\Http\CaptivePortal\AllowedIpForm;
use FreeSense\Http\CaptivePortal\MacForm;
use FreeSense\Http\CaptivePortal\StatusForm;
use FreeSense\Http\SystemCommand;
use FreeSense\Http\CaptivePortal\VoucherExpireForm;
use FreeSense\Http\CaptivePortal\VoucherTestForm;
use FreeSense\Http\CaptivePortal\VoucherForm;
use FreeSense\Http\CaptivePortal\ZonesForm;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/CaptivePortalFixture.php';

$allow = static function (DOMDocument $doc): void {};
$refused = static function (Closure $operation, int $status, ?string $field = null): void {
	try {
		$operation();
	} catch (FormError $error) {
		portalCheck($error->status === $status && ($field === null || isset($error->fields[$field])),
			"refusal $status $field: {$error->status} " . json_encode($error->fields) . ' ' . $error->getMessage());
		return;
	}
	portalCheck(false, "expected a refusal for $field");
};

foreach ([...ZonesForm::cases(), ...ConfigurationForm::cases(), ...MacForm::cases(), ...AllowedIpForm::cases(), ...AllowedHostnameForm::cases(), ...VoucherForm::cases(), ...HaForm::cases(), ...StatusForm::cases(), ...VoucherTestForm::cases(), ...VoucherExpireForm::cases()] as $form) {
	portalCheck(FormInput::limits($form->schema())[0] > 0, "schema of {$form->value}");
}

$dir = sys_get_temp_dir() . '/fs-portal-forms-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$fixture = portalDocument();
	$base = $fixture->saveXML($fixture->documentElement);
	$base = preg_replace('~<captiveportal>.*</captiveportal>~s', '', $base);
	$store->save($base);

	// Zones: name rules, duplicates, a stale revision, then zone ids 2 and 4.
	$zones = static fn(): string => PortalConfig::revision($store->document());
	$add = static fn(string $name, ?string $revision = null) => ZonesForm::Create->execute($store, ['zone' => $name, 'descr' => 'Test',
		'revision' => $revision ?? $zones()], $allow);
	foreach (['1abc', 'bad name', 'rule', 'a'] as $name) $refused(static fn() => $add($name), 422, 'zone');
	$stale = $zones();
	$add('Guest');
	$add('second');
	$refused(static fn() => $add('guest'), 422, 'zone');
	$refused(static fn() => $add('third', $stale), 409);
	$doc = $store->document();
	portalCheck(PortalConfig::text(PortalConfig::zone($doc, 'guest'), 'zoneid') === '2' && PortalConfig::text(PortalConfig::zone($doc, 'second'), 'zoneid') === '4'
		&& PortalConfig::has(PortalConfig::zone($doc, 'guest'), 'localauth_priv'), 'zone ids and defaults');

	// Configuration: the 1.2 checks name their fields; a valid save writes the 1.2 elements.
	$values = ZoneSettings::read($doc, 'guest');
	unset($values['radmac_secret_set'], $values['maxproc']);
	$values = ['enable' => true, 'interface' => ['opt1'], 'auth_server' => ['Local Auth - Local Database'], 'radmac_secret' => ''] + $values;
	$save = static fn(array $change) => ConfigurationForm::Save->execute($store, $change + $values + ['zone' => 'guest',
		'revision' => PortalConfig::revision($store->document(), 'guest')], $allow);
	$refused(static fn() => $save(['interface' => []]), 422, 'interface');
	$refused(static fn() => $save(['interface' => ['opt9']]), 422, 'interface');
	$refused(static fn() => $save(['auth_server' => []]), 422, 'auth_server');
	$refused(static fn() => $save(['auth_server' => ['radius - missing']]), 422, 'auth_server');
	$refused(static fn() => $save(['auth_method' => 'radmac', 'radmac_secret' => 'x']), 422, 'auth_server');
	$refused(static fn() => $save(['idletimeout' => '0']), 422, 'idletimeout');
	$refused(static fn() => $save(['redirurl' => 'javascript:alert(1)']), 422, 'redirurl');
	$refused(static fn() => $save(['httpslogin' => true]), 422, 'certref');
	$refused(static fn() => $save(['freelogins_count' => '2']), 422, 'freelogins_resettimeout');
	$refused(static fn() => $save(['radacct_enable' => true]), 422, 'radacct_server');
	$refused(static fn() => $save(['radiusnasid' => 'a b']), 422, 'radiusnasid');
	$save(['timeout' => '60', 'noconcurrentlogins' => 'disabled', 'termsconditions' => 'Rules <b>apply</b>']);
	$doc = $store->document();
	$zone = PortalConfig::zone($doc, 'guest');
	portalCheck(PortalConfig::has($zone, 'enable') && PortalConfig::text($zone, 'interface') === 'opt1' && PortalConfig::text($zone, 'timeout') === '60'
		&& PortalConfig::child($zone, 'noconcurrentlogins')?->textContent === '' && base64_decode(PortalConfig::text($zone, 'termsconditions')) === 'Rules apply'
		&& !PortalConfig::has($zone, 'peruserbw') && ZoneSettings::read($doc, 'guest')['noconcurrentlogins'] === 'disabled', 'saved zone');
	$order = array_map(static fn(DOMElement $node): string => $node->tagName, iterator_to_array($zone->childNodes));
	portalCheck(array_search('zoneid', $order, true) === 0 && array_search('interface', $order, true) < array_search('enable', $order, true)
		&& array_search('enable', $order, true) < array_search('auth_method', $order, true), 'element order: ' . implode(' ', $order));
	// Another zone cannot take the same interface.
	$refused(static fn() => ConfigurationForm::Save->execute($store, $values + ['zone' => 'second', 'revision' => PortalConfig::revision($store->document(), 'second')], $allow), 422, 'interface');

	// Records: validation, sorting as 1.2 and deletion.
	$record = static fn(SystemCommand $form, array $change) => $form->execute($store, $change + ['zone' => 'guest', 'descr' => '', 'bw_up' => '', 'bw_down' => '',
		'revision' => PortalConfig::revision($store->document(), 'guest')], $allow);
	$refused(static fn() => $record(MacForm::Create, ['action' => 'pass', 'mac' => 'nonsense']), 422, 'mac');
	$refused(static fn() => $record(MacForm::Create, ['action' => 'pass', 'mac' => '02:00:00:00:00:02', 'bw_up' => '0']), 422, 'bw_up');
	$record(MacForm::Create, ['action' => 'pass', 'mac' => '02:00:00:00:00:0B']);
	$record(MacForm::Create, ['action' => 'block', 'mac' => '02-00-00-00-00-0a']);
	$refused(static fn() => $record(MacForm::Create, ['action' => 'pass', 'mac' => '02:00:00:00:00:0a']), 422, 'mac');
	portalCheck(array_column(PortalConfig::records(PortalConfig::zone($store->document(), 'guest'), 'passthrumac'), 'mac')
		=== ['02:00:00:00:00:0a', '02:00:00:00:00:0b'], 'MAC entries lower case and sorted');
	$refused(static fn() => $record(AllowedIpForm::Create, ['ip' => '10.0.0.300', 'sn' => '32', 'dir' => 'both']), 422, 'ip');
	$record(AllowedIpForm::Create, ['ip' => '198.51.100.9', 'sn' => '', 'dir' => 'from']);
	$refused(static fn() => $record(AllowedHostnameForm::Create, ['hostname' => 'not a host', 'dir' => 'both']), 422, 'hostname');
	$record(AllowedHostnameForm::Create, ['hostname' => 'files.example.net', 'dir' => 'to']);
	$record(MacForm::Remove, ['index' => 0]);
	$refused(static fn() => $record(MacForm::Remove, ['index' => 5]), 409);

	// Vouchers: required values, generated keys that belong together, the private key kept when empty, rolls.
	$voucher = static fn(VoucherForm $form, array $change) => $form->execute($store, $change + ['zone' => 'guest',
		'revision' => PortalConfig::revision($store->document(), 'guest')], $allow);
	$settings = ['enable' => true, 'publickey' => '', 'privatekey' => '', 'charset' => 'abcdefgh2345', 'rollbits' => '16', 'ticketbits' => '10',
		'checksumbits' => '5', 'magic' => '77', 'descrmsgnoaccess' => 'No', 'descrmsgexpired' => 'Over'];
	$refused(static fn() => $voucher(VoucherForm::Settings, $settings), 422, 'publickey');
	$pair = $voucher(VoucherForm::Keys, []);
	$other = $voucher(VoucherForm::Keys, []);
	$refused(static fn() => $voucher(VoucherForm::Settings, ['publickey' => $pair['public'], 'privatekey' => $other['private']] + $settings), 422, 'privatekey');
	$refused(static fn() => $voucher(VoucherForm::Settings, ['publickey' => $pair['public'], 'charset' => 'a,b'] + $settings), 422, 'charset');
	$voucher(VoucherForm::Settings, ['publickey' => $pair['public'], 'privatekey' => $pair['private']] + $settings);
	$stored = base64_decode((new DOMXPath($store->document()))->evaluate('string(/freesense/voucher/guest/privatekey)'));
	$voucher(VoucherForm::Settings, ['publickey' => $pair['public']] + $settings);
	portalCheck($stored === $pair['private'] && base64_decode((new DOMXPath($store->document()))->evaluate('string(/freesense/voucher/guest/privatekey)')) === $stored,
		'private key kept');
	$voucher(VoucherForm::CreateRoll, ['number' => '3', 'minutes' => '15', 'count' => '8', 'descr' => 'Desk']);
	$listing = VoucherForm::listing($store->document(), 'guest')->packet()['body']['data'];
	portalCheck($listing['rolls'] === [['number' => 3, 'minutes' => 15, 'count' => 8, 'descr' => 'Desk']] && !str_contains(json_encode($listing), 'PRIVATE'),
		'roll listed, no private key sent');
	$export = VoucherForm::export($store->document(), 'guest', 0)->packet()['body']['data'];
	portalCheck($export['filename'] === 'vouchers_guest_roll3.csv' && substr_count(base64_decode($export['content']), '"') === 16, 'CSV export');
	$voucher(VoucherForm::RemoveRoll, ['index' => 0]);

	// High availability: stored in the 1.2 places; the password is never read back.
	$ha = static fn(array $change) => HaForm::Save->execute($store, $change + ['zone' => 'guest', 'enablebackwardsync' => true, 'backwardsyncip' => '192.0.2.2',
		'backwardsyncuser' => 'sync', 'backwardsyncpassword' => 'synthetic-secret', 'backwardsyncpassword_confirm' => 'synthetic-secret',
		'revision' => PortalConfig::revision($store->document(), 'guest')], $allow);
	$refused(static fn() => $ha(['backwardsyncpassword_confirm' => 'x']), 422, 'backwardsyncpassword_confirm');
	$ha([]);
	portalCheck(!str_contains(json_encode(HaForm::listing($store->document(), 'guest')->packet()), 'synthetic-secret')
		&& !str_contains(json_encode(ConfigurationForm::listing($store->document(), 'guest')->packet()), 'synthetic-secret'), 'secrets stay on the appliance');

	// Files: names, the 1 MiB budget, images decided by content.
	$doc = $store->document();
	foreach (['../x', '.hidden', 'a b'] as $name) {
		try {
			PortalFiles::add($doc, 'guest', $name, 'x');
			portalCheck(false, "accepted $name");
		} catch (InvalidField) {
		}
	}
	portalCheck(PortalFiles::add($doc, 'guest', 'terms.html', 'x') === 'captiveportal-terms.html' && PortalFiles::add($doc, 'guest', 'favicon.ico', 'y') === 'favicon.ico', 'prefix');
	PortalFiles::add($doc, 'guest', 'big.bin', str_repeat('a', PortalFiles::remaining($doc, 'guest')));
	try {
		PortalFiles::add($doc, 'guest', 'one.bin', 'a');
		portalCheck(false, 'budget exceeded');
	} catch (InvalidField) {
	}
	try {
		PortalFiles::saveImage($doc, 'guest', 'logo', '<?php', 'logoimg');
		portalCheck(false, 'not an image');
	} catch (InvalidField) {
	}
	PortalFiles::saveImage($doc, 'guest', 'logo', base64_decode('R0lGODlhAQABAAAAACwAAAAAAQABAAA='), 'logoimg');
	portalCheck(PortalFiles::content($doc, 'guest', 'captiveportal-logo.gif') !== null, 'logo stored in the configuration');

	// Status read models, off the appliance.
	$status = StatusForm::users($store, $store->document(), 'guest')->packet()['body']['data'];
	portalCheck($status['zone'] === 'guest' && $status['rows'] === [], 'status');
	$refused(static fn() => VoucherTestForm::Test->execute($store, ['zone' => 'guest', 'vouchers' => 'abc'], $allow), 503);

	// Unrelated sections are untouched, and a removed zone takes its vouchers with it.
	portalCheck(str_contains($store->read(), '<lan><enable') && str_contains($store->read(), '<group><name>guests</name>'), 'other sections kept');
	ZonesForm::Remove->execute($store, ['zone' => 'guest', 'revision' => $zones()], $allow);
	portalCheck(!isset(PortalConfig::zones($store->document())['guest']) && PortalConfig::voucher($store->document(), 'guest') === null, 'zone removed');

	// The router: each read needs its own page grant.
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $dir, '', '', 0);
	$secret = str_repeat('N', 43);
	$grant = static fn(string $privilege): string => str_replace('</system>', '<user><name>tester</name><priv>page-system-restapi-keys</priv><priv>' . $privilege
		. '</priv></user></system><restapi><enable/><apitoken><username>tester</username><id>000000000001</id><hash>' . hash('sha256', $secret)
		. '</hash></apitoken></restapi>', $base);
	$request = ['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => 'GET',
		'REQUEST_URI' => '/api/v1/services/captive-portal', 'HTTP_AUTHORIZATION' => 'Bearer fsk_000000000001_' . $secret];
	foreach (['page-services-captiveportal-zones' => 200, 'page-services-captiveportal-vouchers' => 403, 'page-status-captiveportal' => 403] as $privilege => $expected) {
		$store->save($grant($privilege));
		$actual = $router->dispatch($request)->packet()['status'];
		portalCheck($actual === $expected, "$privilege answered $actual");
	}
	$store->save($grant('page-status-captiveportal'));
	portalCheck($router->dispatch(['REQUEST_URI' => '/api/v1/status/captive-portal'] + $request)->packet()['status'] === 200, 'status read grant');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
echo "Captive portal forms: OK\n";
