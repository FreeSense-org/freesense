<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* The Setup Guide: prefill, per-step checks that write nothing, finish in one commit, skip and the address confirm/rollback. */
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\AdministratorAccount;
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\Accounts\ConfigurationReplacement;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\System\SetupGuide\SetupGuide;
use FreeSense\Http\FormError;
use FreeSense\Http\System\SetupGuideForm;
use FreeSense\Http\System\SetupGuidePage;
use FreeSense\Installer\FirstBootSettings;
use FreeSense\System\SetupGuide\LanDhcpRange;
use FreeSense\System\SetupGuide\ManagementAddressGuard;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use FreeSense\System\TimezoneCatalog;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require_once __DIR__ . '/AccountFakeSystem.php';

function guideCheck(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message . ' (line ' . debug_backtrace()[0]['line'] . ')');
	}
}
function guideRefuses(callable $operation, int $status, ?string $field = null): void {
	try {
		$operation();
	} catch (FormError $error) {
		guideCheck($error->status === $status && ($field === null || isset($error->fields[$field])),
			'Wrong refusal at ' . debug_backtrace()[0]['line'] . ': ' . $error->status . ' ' . $error->getMessage() . ' ' . json_encode($error->fields));
		return;
	}
	throw new RuntimeException('Expected a refusal at line ' . debug_backtrace()[0]['line'] . '.');
}

// ---- the DHCP pool follows the LAN (1.2 setup wizard) -------------------------------------------------------------------
guideCheck(LanDhcpRange::propose('10.0.0.1', 24, '192.168.1.100', '192.168.1.199') === ['from' => '10.0.0.10', 'to' => '10.0.0.245'], 'Pool above the address.');
guideCheck(LanDhcpRange::propose('10.0.0.254', 24, null, null) === ['from' => '10.0.0.10', 'to' => '10.0.0.245'], 'Pool below the address.');
guideCheck(LanDhcpRange::propose('10.0.0.1', 28, null, null) === ['from' => '10.0.0.2', 'to' => '10.0.0.14'], 'Small subnet.');
guideCheck(LanDhcpRange::propose('192.168.1.1', 24, '192.168.1.100', '192.168.1.199') === null, 'A fitting pool stays.');

$root = realpath(sys_get_temp_dir()) . '/freesense-guide-' . bin2hex(random_bytes(6));
mkdir($root . '/cfg', 0700, true);
$system = new AccountFakeSystem($root . '/os');
$system->users['root'] = ['name' => 'root', 'hash' => '*', 'uid' => '0', 'gid' => '0', 'comment' => 'Charlie &', 'home' => '/root', 'shell' => '/bin/sh'];
mkdir($root . '/os/root', 0700, true);
$store = new ConfigurationStore($root . '/cfg');
$settings = FirstBootSettings::fromArray(['version' => FirstBootSettings::VERSION, 'hostname' => 'FreeSense', 'domain' => 'home.arpa',
	'wan' => ['device' => 'em0'], 'lan' => ['device' => 'em1', 'address' => '192.168.1.1', 'prefix' => 24]]);
$secret = str_repeat('A', 43);
$xml = AdministratorAccount::withHash($settings->apply(ConfigurationStore::INITIAL_XML), password_hash('first password', PASSWORD_BCRYPT, ['cost' => 10]));
$token = static fn(string $id, string $scopes): string => "<apitoken><username>admin</username><id>$id</id><scopes>$scopes</scopes><hash>"
	. hash('sha256', $secret) . '</hash></apitoken>';
$store->save(str_replace('</freesense>', '<restapi><enable/>' . $token('000000000001', '') . $token('000000000002', 'system.settings:write')
	. '</restapi></freesense>', $xml));
$collector = IfconfigFixture::collector(static fn(): string => implode("\n", [
	'em0: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:01", "\tinet 198.51.100.10 netmask 0xffffff00 broadcast 198.51.100.255",
	'em1: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500', "\tether 52:54:00:00:00:02", "\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255",
]));
$devices = static fn(): array => $collector->collect()->devices;
$as = static fn(string $id): Closure => static fn(DOMDocument $document): ApiIdentity => ApiIdentity::authenticate($document, "Bearer fsk_{$id}_$secret", time())
	?? throw new FormError(403, 'forbidden', 'Access changed.');
$admin = $as('000000000001');
$accounts = new AccountService($store, new AccountOs($system->run(), $root . '/os'), new BcryptHasher(10));
$applied = [];
$restarts = 0;
$apply = static function (string $area) use (&$applied): array {
	$applied[] = $area;
	return [['step' => $area, 'ok' => true, 'detail' => '']];
};
$restart = static function () use (&$restarts): void {
	$restarts++;
};
$run = static fn(SetupGuideForm $form, array $values, ?Closure $who = null): array => $form->execute($store, $values, $who ?? $admin, $devices, $apply,
	$restart, $accounts, $collector);
$page = new SetupGuidePage($devices);
$read = static fn(): array => $page->read($store, $store->document(), SetupGuideForm::PATH)->packet()['body']['data'];

try {
	(new SetupGuideMarker($store->directory))->mark();
	$data = $read();
	$answers = $data['answers'] + ['password' => '', 'password_confirm' => ''];
	guideCheck($answers['mode'] === 'router' && !$data['facts']['single'] && $answers['lan_type'] === 'static' && $answers['appliance_device'] === 'em1'
		&& $answers['appliance_ip'] === '192.168.1.1', 'Mode prefill: ' . json_encode($answers));
	guideCheck($data['pending'] === true && $data['guard'] === null && $answers['hostname'] === 'FreeSense' && $answers['wan_type'] === 'dhcp'
		&& $answers['lan_ip'] === '192.168.1.1' && $answers['lan_subnet'] === '24' && $answers['pppoe_password'] === ''
		&& $data['facts']['hasWan'] && $data['facts']['hasLan'], 'Prefill: ' . json_encode($data['answers']));
	guideCheck(!str_contains(json_encode($data), 'first password') && !str_contains(json_encode($data), '$2y$'), 'The read leaks a password.');
	guideCheck(array_diff_key(SetupGuideForm::answers(), $answers) === [] && array_diff_key($answers, SetupGuideForm::answers()) === [], 'Answers and schema differ.');
	$schema = SetupGuideForm::Finish->schema();
	guideCheck($schema['fields']['password']['sensitive'] && $schema['fields']['pppoe_password']['sensitive'] && $schema['fields']['pptp_password']['sensitive'],
		'Passwords are write-only.');

	$before = $store->read();
	$checker = static fn(array $answers): Closure => static fn(string $step, array $change) => $run(SetupGuideForm::Check, $change + ['step' => $step] + $answers);
	$check = $checker($answers);
	guideRefuses(fn() => $check('basics', ['hostname' => 'bad.name']), 422, 'hostname');
	guideRefuses(fn() => $check('basics', ['dns_primary' => '9.9.9.9', 'dns_secondary' => 'nope']), 422, 'dns_secondary');
	if (is_dir(TimezoneCatalog::ROOT)) {
		guideRefuses(fn() => $check('time', ['timeserver' => 'pool.ntp.org bad_host!']), 422, 'timeserver');
		$ok = $check('time', ['timeserver' => '0.pool.ntp.org 1.pool.ntp.org', 'timezone' => 'Europe/Berlin']);
		guideCheck($ok['changed'] === ['general'] && !$ok['restart'], 'Time check: ' . json_encode($ok));
	}
	$static = ['wan_type' => 'static', 'wan_ip' => '198.51.100.10', 'wan_subnet' => '24', 'wan_gateway' => '198.51.100.1'];
	guideRefuses(fn() => $check('wan', ['wan_gateway' => '203.0.113.1'] + $static), 422, 'wan_gateway');
	guideRefuses(fn() => $check('wan', ['wan_ip' => ''] + $static), 422, 'wan_ip');
	guideRefuses(fn() => $check('wan', ['wan_mtu' => '100']), 422, 'wan_mtu');
	guideRefuses(fn() => $check('wan', ['wan_mss' => '12']), 422, 'wan_mss');
	guideRefuses(fn() => $check('wan', ['wan_mac' => 'zz']), 422, 'wan_mac');
	guideRefuses(fn() => $check('wan', ['wan_type' => 'pppoe', 'pppoe_username' => 'user@isp']), 422, 'pppoe_password');
	guideRefuses(fn() => $check('wan', ['wan_type' => 'pppoe', 'pppoe_password' => 'x']), 422, 'pppoe_username');
	guideRefuses(fn() => $check('wan', ['wan_type' => 'pptp', 'pptp_username' => 'u', 'pptp_password' => 'p']), 422);
	guideCheck($check('wan', $static)['changed'] === ['wan'], 'Static WAN check.');
	// A static WAN may take the LAN's present network when the LAN moves in the same run.
	$swap = ['wan_type' => 'static', 'wan_ip' => '192.168.1.2', 'wan_subnet' => '24', 'wan_gateway' => '192.168.1.254', 'lan_ip' => '10.0.0.1'];
	guideCheck($check('wan', $swap)['changed'] === ['wan'], 'The WAN step ignores the LAN that is still to be asked.');
	guideRefuses(fn() => $check('lan', ['lan_subnet' => '32', 'lan_ip' => '10.0.0.1']), 422);
	guideRefuses(fn() => $check('lan', ['lan_ip' => '10.0.0.0']), 422, 'lan_ip');
	guideRefuses(fn() => $check('lan', ['lan_ip' => '']), 422, 'lan_ip');
	guideRefuses(fn() => $check('password', ['password' => 'short', 'password_confirm' => 'short']), 422, 'password');
	guideRefuses(fn() => $check('password', ['password' => 'long enough 1', 'password_confirm' => 'different']), 422, 'password_confirm');
	$moves = $check('review', ['lan_ip' => '10.0.0.1']);
	guideCheck($moves['moves'] && $moves['restart'] && $moves['url'] === 'https://10.0.0.1/', 'The review names the new address: ' . json_encode($moves));
	guideCheck($store->read() === $before, 'A check wrote the configuration.');

	// A scoped key never runs the guide, whatever its grants.
	guideRefuses(fn() => $run(SetupGuideForm::Check, ['step' => 'basics'] + $answers, $as('000000000002')), 403);
	guideRefuses(fn() => $run(SetupGuideForm::Skip, [], $as('000000000002')), 403);
	guideRefuses(fn() => $run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => true] + $answers, $as('000000000002')), 403);
	guideCheck((new SetupGuideMarker($store->directory))->pending(), 'A refused skip cleared the mark.');

	// Finishing without a change writes nothing.
	$result = $run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => true] + $answers);
	guideCheck($result['changed'] === [] && !$result['restart'] && $applied === [] && $restarts === 0 && $store->read() === $before
		&& !(new SetupGuideMarker($store->directory))->pending(), 'An unchanged finish: ' . json_encode($result));

	guideRefuses(fn() => $run(SetupGuideForm::Finish, ['revision' => str_repeat('0', 64), 'restart' => true, 'lan_ip' => '10.0.0.1'] + $answers), 409);
	guideRefuses(fn() => $run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => true, 'lan_ip' => '10.0.0.1',
		'wan_mtu' => '1'] + $answers), 422, 'wan_mtu');
	guideCheck($store->read() === $before && (new ManagementAddressGuard($store->directory))->read() === null, 'A refused finish wrote something.');

	// A new LAN address, name and password in one go.
	(new SetupGuideMarker($store->directory))->mark();
	$result = $run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => true, 'hostname' => 'edge', 'dns_primary' => '9.9.9.9',
		'lan_ip' => '10.0.0.1', 'password' => 'a new password', 'password_confirm' => 'a new password'] + $answers);
	$path = new DOMXPath($store->document());
	guideCheck($result['changed'] === ['general', 'lan', 'password'] && $result['moves'] && $result['restarting'] && $restarts === 1 && $applied === ['general']
		&& $result['url'] === 'https://10.0.0.1/', 'Finish: ' . json_encode($result));
	guideCheck($path->evaluate('string(/freesense/system/hostname)') === 'edge' && $path->evaluate('string(/freesense/system/dnsserver)') === '9.9.9.9'
		&& $path->evaluate('string(/freesense/interfaces/lan/ipaddr)') === '10.0.0.1'
		&& $path->evaluate('string(/freesense/dhcpd/lan/range/from)') === '10.0.0.10' && $path->evaluate('string(/freesense/dhcpd/lan/range/to)') === '10.0.0.245'
		&& $path->evaluate('string(/freesense/interfaces/wan/ipaddr)') === 'dhcp', 'Saved settings: ' . $store->read());
	guideCheck(password_verify('a new password', $path->evaluate('string(/freesense/system/user[uid="0"]/bcrypt-hash)'))
		&& !str_contains($store->read(), 'a new password') && !str_contains(implode(' ', $system->log), 'a new password'), 'Administrator password.');
	guideCheck($path->query('/freesense/restapi/apitoken')->length === 2, 'The sessions and keys stay.');
	guideCheck(!(new SetupGuideMarker($store->directory))->pending(), 'The mark stayed.');

	// Confirm or roll back.
	$guard = new ManagementAddressGuard($store->directory);
	guideCheck($guard->read()['oldUrl'] === 'https://192.168.1.1/' && $guard->read()['newUrl'] === 'https://10.0.0.1/' && $guard->read()['deadline'] === null, 'Guard record.');
	guideRefuses(fn() => $run(SetupGuideForm::Confirm, []), 409);
	$changed = $store->read();
	guideCheck($guard->arm($store->document(), 1000) && $guard->read()['deadline'] === 1000 + ManagementAddressGuard::MINUTES * 60, 'Arming.');
	guideCheck($read()['guard']['armed'] === true, 'The page shows the waiting confirmation.');
	$run(SetupGuideForm::Confirm, []);
	guideCheck($guard->read() === null && $store->read() === $changed, 'Confirm keeps the settings.');

	$data = $read();
	$answers = $data['answers'] + ['password' => '', 'password_confirm' => ''];
	$run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => false, 'lan_ip' => '172.16.0.1'] + $answers);
	guideCheck($restarts === 1 && $guard->arm($store->document(), 2000), 'A restart can be left for later.');
	guideCheck($guard->restore($store), 'Rollback.');
	$path = new DOMXPath($store->document());
	guideCheck($path->evaluate('string(/freesense/interfaces/lan/ipaddr)') === '10.0.0.1' && $path->evaluate('string(/freesense/dhcpd/lan/range/from)') === '10.0.0.10'
		&& $guard->read() === null && $path->evaluate('string(/freesense/system/hostname)') === 'edge', 'Rollback restores the network only.');
	// A later change of the network by someone else is never undone.
	$data = $read();
	$answers = $data['answers'] + ['password' => '', 'password_confirm' => ''];
	$run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => false, 'lan_ip' => '172.16.0.1'] + $answers);
	$store->update(static fn(string $text): string => str_replace('172.16.0.1', '172.16.0.9', $text));
	guideCheck(!$guard->arm($store->document(), 3000) && $guard->read() === null, 'A stale guard is dropped.');

	// PPPoE: the link record, the write-only password, and a restart because mpd5 starts at boot.
	$data = $read();
	$answers = $data['answers'] + ['password' => '', 'password_confirm' => ''];
	$applied = [];
	$result = $run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => false, 'wan_type' => 'pppoe', 'pppoe_username' => 'user@isp',
		'pppoe_password' => 'dsl secret', 'pppoe_service' => 'isp', 'pppoe_ondemand' => true, 'pppoe_idle' => '120', 'wan_blockpriv' => true,
		'wan_blockbogons' => true] + $answers);
	$path = new DOMXPath($store->document());
	guideCheck($result['restart'] && !$result['restarting'] && $applied === [] && $path->evaluate('string(/freesense/interfaces/wan/ipaddr)') === 'pppoe'
		&& $path->evaluate('string(/freesense/ppps/ppp/username)') === 'user@isp' && $path->evaluate('string(/freesense/ppps/ppp/ports)') === 'em0'
		&& $path->evaluate('string(/freesense/ppps/ppp/password)') === base64_encode('dsl secret')
		&& $path->evaluate('string(/freesense/ppps/ppp/idletimeout)') === '120' && $path->query('/freesense/ppps/ppp/ondemand')->length === 1
		&& $path->query('/freesense/interfaces/wan/blockpriv')->length === 1, 'PPPoE: ' . $store->read());
	$data = $read();
	guideCheck($data['facts']['pppoeStored'] && $data['answers']['pppoe_password'] === '' && $data['answers']['pppoe_username'] === 'user@isp'
		&& $data['facts']['wanDevice'] === 'em0' && !str_contains(json_encode($data), 'dsl secret') && !str_contains(json_encode($data), base64_encode('dsl secret')),
		'PPPoE prefill: ' . json_encode($data));

	// A single-interface appliance: the LAN and what depends on it go, only with an explicit confirmation.
	$store->save($before);
	$data = $read();
	$answers = $data['answers'] + ['password' => '', 'password_confirm' => ''];
	guideCheck($data['facts']['removes'] !== [] && $data['facts']['ports'] === ['em0', 'em1'], 'Removals: ' . json_encode($data['facts']));
	$check = $checker($answers);
	$single = ['mode' => 'appliance'];
	guideRefuses(fn() => $check('wan', ['appliance_device' => 'em9'] + $single), 422, 'appliance_device');
	guideRefuses(fn() => $check('wan', ['appliance_ip' => ''] + $single), 422, 'appliance_ip');
	guideRefuses(fn() => $check('wan', ['appliance_gateway' => '203.0.113.1'] + $single), 422, 'appliance_gateway');
	$staged = $check('review', $single);
	guideCheck($staged['restart'] && $staged['changed'] === ['network'] && $staged['url'] === 'https://192.168.1.1/' && $store->read() === $before,
		'Appliance check: ' . json_encode($staged));
	guideRefuses(fn() => $run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => true] + $single + $answers), 422, 'confirm_removal');
	guideCheck($store->read() === $before, 'An unconfirmed switch wrote the configuration.');
	$applied = [];
	$result = $run(SetupGuideForm::Finish, ['revision' => $data['revision'], 'restart' => false, 'confirm_removal' => true] + $single + $answers);
	$path = new DOMXPath($store->document());
	guideCheck($result['restart'] && $applied === [] && $path->query('/freesense/interfaces/*')->length === 1
		&& $path->evaluate('string(/freesense/interfaces/wan/if)') === 'em1' && $path->evaluate('string(/freesense/interfaces/wan/ipaddr)') === '192.168.1.1'
		&& $path->query('/freesense/interfaces/wan/upstream4')->length === 0 && $path->query('/freesense/dhcpd/lan')->length === 0, 'Appliance: ' . $store->read());
	$data = $read();
	$answers = $data['answers'] + ['password' => '', 'password_confirm' => ''];
	guideCheck($answers['mode'] === 'appliance' && $data['facts']['single'] && $data['facts']['removes'] === [] && !$data['facts']['hasLan'], 'Appliance prefill.');
	$check = $checker($answers);
	guideRefuses(fn() => $check('basics', ['mode' => 'router']), 422, 'mode');
	guideCheck($check('review', [])['changed'] === [], 'An unchanged appliance.');
	$staged = ConfigurationDocument::parse($store->read());
	(new SetupGuide())->stage($staged, ['appliance_gateway' => '192.168.1.254'] + $answers, 'review', $devices(), new WanAddress($store, $collector));
	guideCheck(ApplianceTopology::of($staged)->single, 'Changing an appliance loses the single-interface choice.');
	$gateway = $check('review', ['appliance_gateway' => '192.168.1.254']);
	guideCheck($gateway['changed'] === ['network'] && !$gateway['moves'], 'A gateway does not move the WebUI: ' . json_encode($gateway));
	// The guarded switch can be undone as a whole.
	if ($result['moves']) {
		guideCheck($guard->arm($store->document(), 4000) && $guard->restore($store), 'Appliance rollback.');
		guideCheck((new DOMXPath($store->document()))->query('/freesense/interfaces/lan')->length === 1, 'The LAN is back.');
	}

	(new SetupGuideMarker($store->directory))->mark();
	$run(SetupGuideForm::Skip, []);
	guideCheck(!(new SetupGuideMarker($store->directory))->pending(), 'Skip.');

	// A restore, import or any other replacement of the whole configuration ends the first run; a refused one does not.
	$marker = new SetupGuideMarker($store->directory);
	$marker->mark();
	try {
		(new ConfigurationReplacement($store))->replace(static fn(): string => throw new DomainException('refused'));
	} catch (DomainException) {
	}
	guideCheck($marker->pending(), 'A refused replacement cleared the mark.');
	(new ConfigurationReplacement($store))->replace(static fn(): string => $before);
	guideCheck(!$marker->pending(), 'A replaced configuration still opens the guide.');

	// The review warns when a network change would take saved but never applied firewall changes along.
	$store->save($before);
	$data = $read();
	$answers = $data['answers'] + ['password' => '', 'password_confirm' => ''];
	$review = static fn(array $change, bool $waiting): array => SetupGuideForm::Check->execute($store, $change + ['step' => 'review'] + $answers,
		$admin, $devices, collector: $collector, drafts: static fn(): bool => $waiting);
	guideCheck($review($static, true)['drafts'] === true && $review(['lan_ip' => '10.0.0.1'], true)['drafts'] === true, 'Drafts are not announced.');
	guideCheck($review($static, false)['drafts'] === false, 'A warning without drafts.');
	guideCheck($review(['hostname' => 'other'], true)['drafts'] === false, 'A change that loads no firewall rules warns.');
} finally {
	exec('rm -rf ' . escapeshellarg($root));
}
echo "Setup Guide: prefill, per-step refusals, one-commit finish, write-only passwords, skip and address confirm or rollback pass.\n";
