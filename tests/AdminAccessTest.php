<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\System\AdminAccessForm;
use FreeSense\Http\System\AdminAccessPage;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\LanManagementRead;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\PageCatalog;
use FreeSense\System\Admin\AdminAccessApplier;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Admin\AntiLockoutGuard;
use FreeSense\System\Admin\ConsoleFacts;
use FreeSense\System\CommandOutput;
use FreeSense\System\Ssh\SerialConsoleService;
use FreeSense\System\Ssh\SshdService;
use FreeSense\System\Ssh\SshGuardService;
use FreeSense\Validation\InvalidField;
use FreeSense\Web\AdminAccessSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkAdmin(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** Save through the domain class the way the form does: the current revision, only the given fields changed. */
function adminSave(DOMDocument $document, array $fields, ?AntiLockoutGuard $guard = null, string $primary = 'video'): array {
	$revision = AdminAccessConfig::view($document, $primary)['revision'];
	AdminAccessConfig::replace($document, $revision, $fields, $primary, $guard ?? new AntiLockoutGuard());
	return AdminAccessConfig::view($document, $primary);
}

function adminField(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		checkAdmin($error->field === $field, "Expected the error on $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a field error on $field.");
}

$document = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain>'
	. '<webgui><protocol>https</protocol></webgui><user><name>custom</name><customsettings/></user>'
	. '<user><name>inherit</name></user></system></freesense>');
$defaults = AdminAccessSettings::draft($document);
checkAdmin(!$defaults['pagenamefirst'] && !$defaults['webgui-login-messages'], 'Pinned defaults');
$saved = adminSave($document, ['pagenamefirst' => true]);
checkAdmin(!$saved['webgui-login-messages'] && $saved['pagenamefirst'], 'Partial save');
$xml = $document->saveXML();
try {
	AdminAccessConfig::replace($document, $defaults['revision'], ['webgui-login-messages' => true], 'video', new AntiLockoutGuard());
	throw new RuntimeException('Accepted stale change.');
} catch (DomainException) {}
checkAdmin($xml === $document->saveXML() && str_contains($xml, '<protocol>https</protocol>'), 'Preserve scoped settings');
checkAdmin(AdminAccessSettings::title($document, 'custom') === ['host'=>'edge.lab.test','pageFirst'=>false], 'Personal override');
checkAdmin(AdminAccessSettings::title($document, 'inherit') === ['host'=>'edge.lab.test','pageFirst'=>true], 'Global setting');
$document->getElementsByTagName('hostname')->item(0)->textContent = '<bad>';
checkAdmin(AdminAccessSettings::title($document, 'inherit') === ['host'=>'FreeSense','pageFirst'=>true,'fallback'=>true], 'Invalid display name fallback');
adminSave($document, ['pagenamefirst' => false]);
checkAdmin(AdminAccessSettings::draft($document) === $defaults, 'Restore initial settings');

// The form descriptor: every field declared once for client and server, unsupported and dropped fields refused.
$schema = AdminAccessForm::Save->schema();
checkAdmin(AdminAccessForm::Save->value === 'saveAdminAccess' && AdminAccessForm::cases() === [AdminAccessForm::Save], 'One registered command');
$server = ['CONTENT_TYPE'=>'application/json'];
$body = static function (array $change = []) use ($document): array {
	$view = AdminAccessConfig::view($document, 'video');
	return array_diff_key($change + $view, ['webguiPort' => 1, 'certificates' => 1, 'lockoutInterface' => 1, 'loginProtection' => 1]);
};
checkAdmin(FormInput::read($server, $schema, json_encode($body(), JSON_THROW_ON_ERROR)) !== [], 'The saved values are a valid request');
foreach ([['pagenamefirst'=>'yes'], ['enablesshd'=>1], ['loginautocomplete'=>true], ['sshport'=>0], ['sshport'=>65536], ['sshport'=>'22'], ['sshdkeyonly'=>'maybe'],
	['serialspeed'=>'1200'], ['primaryconsole'=>'both'], ['althostnames'=>['bad host']], ['althostnames'=>['a.test', 'a.test']], ['althostnames'=>'a.test'],
	['sshguard_threshold'=>0], ['sshguard_blocktime'=>-5], ['sshguard_detection_time'=>31536001], ['sshguard_whitelist'=>['not-an-address']],
	['sshguard_whitelist'=>['10.0.0.1/24']], ['webguiproto'=>'http'], ['webguiport'=>0], ['webguiport'=>65536], ['webguiport'=>'443'], ['ssl-certref'=>"a
b"], ['roaming'=>true]] as $bad) {
	try {
		FormInput::read($server, $schema, json_encode($body($bad), JSON_THROW_ON_ERROR));
		throw new RuntimeException('Accepted invalid or unsupported field: ' . json_encode($bad));
	} catch (FormError $error) { checkAdmin($error->status === 422, 'Expected form validation'); }
}
$missing = $body();
unset($missing['enablesshd']);
try {
	FormInput::read($server, $schema, json_encode($missing, JSON_THROW_ON_ERROR));
	throw new RuntimeException('Accepted a missing required field.');
} catch (FormError $error) { checkAdmin(array_key_exists('enablesshd', $error->fields), 'A missing field is named'); }
foreach (['webgui-hsts','webgui-login-messages','noantilockout','nodnsrebindcheck','althostnames','pagenamefirst','webgui-api-key-sign-in',
	'enablesshd','sshdkeyonly','sshdagentforwarding','sshport',
	'sshguard_threshold','sshguard_blocktime','sshguard_detection_time','sshguard_whitelist','enableserial','serialspeed','primaryconsole','disableconsolemenu'] as $field) {
	checkAdmin($schema['fields'][$field]['required'] === true && isset($schema['fields'][$field]['label']), "Field $field is declared");
}
foreach (['page-system-advanced-admin','api-system-settings-write'] as $grant) {
	checkAdmin(ApiPermission::EditAdminAccess->permits([$grant], ['system.settings:write']), 'Pinned write grant');
	checkAdmin(!ApiPermission::EditAdminAccess->permits([$grant], ['system.settings:read']), 'Read-only scope');
	checkAdmin(!ApiPermission::EditAdminAccess->permits([$grant,'user-config-readonly'], ['system.settings:write']), 'Read-only owner');
	checkAdmin(!ApiPermission::EditAdminAccess->permits([$grant], ['system.settings:write'], true), 'Read-only key');
}
checkAdmin(ApiPermission::AdminAccess->permits(['api-system-settings-read'], ['system.settings:read']), 'Pinned read grant');
checkAdmin(!ApiPermission::AdminAccess->permits(['page-system-gateways'], ['system.settings:write']), 'Foreign page');

// A 1.2 configuration: every element is read back as the pinned page showed it, and a save that changes nothing is byte-identical.
$old = '<freesense format="2.0"><system><hostname>edge</hostname><domain>lab.test</domain><enableserial/><serialspeed>57600</serialspeed><primaryconsole>serial</primaryconsole>'
	. '<disableconsolemenu/><sshguard_threshold>40</sshguard_threshold><sshguard_blocktime>300</sshguard_blocktime><sshguard_detection_time>3600</sshguard_detection_time>'
	. '<sshguard_whitelist>10.0.0.0/24 192.0.2.7</sshguard_whitelist>'
	. '<webgui><protocol>https</protocol><port>8443</port><ssl-certref>abc123</ssl-certref><max_procs>4</max_procs><disablehttpredirect/><disablehsts/><ocsp-staple/>'
	. '<loginautocomplete/><quietlogin/><roaming>enabled</roaming><noantilockout/><nodnsrebindcheck/><nohttpreferercheck/><althostnames>fw.lab.test 192.0.2.1</althostnames><pagenamefirst/></webgui>'
	. '<ssh><enable>enabled</enable><port>2222</port><sshdkeyonly>both</sshdkeyonly><sshdagentforwarding>enabled</sshdagentforwarding></ssh></system>'
	. '<interfaces><lan><enable/><if>em0</if></lan></interfaces><filter><rule><type>pass</type><descr>keep &amp; hold</descr></rule></filter><other>keep</other></freesense>';
$import = ConfigurationDocument::parse($old);
$view = AdminAccessConfig::view($import, 'video');
checkAdmin($view['webgui-hsts'] && $view['webgui-login-messages'] && $view['noantilockout'] && $view['nodnsrebindcheck'] && $view['pagenamefirst']
	&& $view['althostnames'] === ['fw.lab.test', '192.0.2.1'] && $view['enablesshd'] && $view['sshport'] === 2222 && $view['sshdkeyonly'] === 'both'
	&& $view['sshdagentforwarding'] && $view['sshguard_threshold'] === 40 && $view['sshguard_blocktime'] === 300 && $view['sshguard_detection_time'] === 3600
	&& $view['sshguard_whitelist'] === ['10.0.0.0/24', '192.0.2.7'] && $view['enableserial'] && $view['serialspeed'] === '57600' && $view['primaryconsole'] === 'serial'
	&& $view['disableconsolemenu'] && !$view['webgui-api-key-sign-in'] && $view['lockoutInterface'] === 'LAN' && $view['webguiPort'] === 443, 'A 1.2 configuration reads back');
$before = $import->saveXML();
adminSave($import, array_diff_key($view, ['revision' => 1, 'webguiPort' => 1, 'lockoutInterface' => 1]));
checkAdmin($import->saveXML() === $before, 'Saving unchanged values is byte-identical');
// Changing every option writes only the owned elements; the dropped options and all other sections stay.
adminSave($import, ['webgui-hsts' => false, 'webgui-login-messages' => false, 'nodnsrebindcheck' => false, 'althostnames' => ['new.lab.test'], 'pagenamefirst' => false,
	'webgui-api-key-sign-in' => true, 'enablesshd' => false, 'sshport' => 22, 'sshdkeyonly' => 'disabled', 'sshdagentforwarding' => false, 'sshguard_threshold' => 30,
	'sshguard_blocktime' => 120, 'sshguard_detection_time' => 1800, 'sshguard_whitelist' => [], 'enableserial' => false, 'serialspeed' => '115200', 'primaryconsole' => 'video',
	'disableconsolemenu' => false]);
$after = $import->saveXML();
foreach (['<protocol>https</protocol>', '<port>8443</port>', '<ssl-certref>abc123</ssl-certref>', '<max_procs>4</max_procs>',
	'<disablehttpredirect/>', '<ocsp-staple/>', '<loginautocomplete/>',
	'<roaming>enabled</roaming>', '<nohttpreferercheck/>', '<noantilockout/>', '<interfaces><lan><enable/><if>em0</if></lan></interfaces>',
	'<filter><rule><type>pass</type><descr>keep &amp; hold</descr></rule></filter><other>keep</other>'] as $kept) {
	checkAdmin(str_contains($after, $kept), "Kept $kept");
}
foreach (['<disablehsts/>', '<quietlogin/>', '<nodnsrebindcheck/>', '<pagenamefirst/>', '<enableserial/>', '<serialspeed>', '<sshguard_threshold>',
	'<sshguard_whitelist>', '<port>2222</port>',
	'<sshdkeyonly>', '<disableconsolemenu/>'] as $gone) {
	checkAdmin(!str_contains($after, $gone), "Removed $gone");
}
checkAdmin(str_contains($after, '<althostnames>new.lab.test</althostnames>') && str_contains($after, '<apikeysignin/>')
	&& str_contains($after, '<primaryconsole>video</primaryconsole>'), 'New values written');
// The ssh element keeps its own pinned spelling when enabled again.
adminSave($import, ['enablesshd' => true, 'sshdagentforwarding' => true, 'sshport' => 2200, 'sshdkeyonly' => 'enabled']);
checkAdmin(str_contains($import->saveXML(), '<enable>enabled</enable>') && str_contains($import->saveXML(), '<sshdagentforwarding>enabled</sshdagentforwarding>')
	&& str_contains($import->saveXML(), '<port>2200</port>') && str_contains($import->saveXML(), '<sshdkeyonly>enabled</sshdkeyonly>'),
		'Secure shell elements use the pinned spelling');

// Field errors carry the field name. Nothing is written when a value is refused.
$plain = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>edge</hostname></system></freesense>');
$plainXml = $plain->saveXML();
adminField(static fn() => adminSave($plain, ['sshport' => 443]), 'sshport');
adminField(static fn() => adminSave($plain, ['sshport' => 70000]), 'sshport');
adminField(static fn() => adminSave($plain, ['althostnames' => ['bad host']]), 'althostnames');
adminField(static fn() => adminSave($plain, ['sshguard_whitelist' => ['10.0.0.1/24']]), 'sshguard_whitelist');
adminField(static fn() => adminSave($plain, ['sshguard_threshold' => 0]), 'sshguard_threshold');
adminField(static fn() => adminSave($plain, ['primaryconsole' => 'serial', 'enableserial' => false]), 'primaryconsole');
adminField(static fn() => adminSave($plain, ['sshdkeyonly' => 'x']), 'sshdkeyonly');
checkAdmin($plain->saveXML() === $plainXml, 'Refused values write nothing');
adminSave($plain, ['enableserial' => true, 'primaryconsole' => 'serial'], null, 'video');
checkAdmin(str_contains($plain->saveXML(), '<primaryconsole>serial</primaryconsole>'), 'Primary console differing from the running one is stored');
$primaryOnly = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>edge</hostname></system></freesense>');
adminSave($primaryOnly, ['enableserial' => true], null, 'serial');
checkAdmin(!str_contains($primaryOnly->saveXML(), 'primaryconsole')
	&& AdminAccessConfig::serial(AdminAccessConfig::stored($primaryOnly), 'serial')->primary === 'serial',
	'The running primary console is the default');

// Anti-lockout (D1a-4): off to on of the disable switch needs another saved rule that keeps the webConfigurator reachable.
$rule = static fn(string $inner): DOMDocument => ConfigurationDocument::parse(
	'<freesense format="2.0"><system><hostname>edge</hostname></system><firewall>' . $inner . '</firewall></freesense>');
$passAny = '<rule enabled="true" action="pass" interface="lan" protocol="tcp" source="any" destination="any"/>';
$passHttps = '<rule enabled="true" action="pass" protocol="tcp" source="any" destination="any" destination_port="80"/>';
foreach ([['', 'no rule'], ['<rule enabled="false" action="pass" protocol="tcp"/>', 'disabled rule'],
	['<rule enabled="true" action="block"/>', 'block rule'], ['<rule enabled="true" action="pass" interface="wan" protocol="tcp"/>', 'wrong interface'],
	['<rule enabled="true" action="pass" protocol="udp"/>', 'udp only'], ['<rule enabled="true" action="pass" protocol="tcp" destination_port="80"/>', 'other port'],
	['<rule enabled="true" action="pass" protocol="tcp" family="inet6"/>', 'IPv6 only']] as [$inner, $why]) {
	$locked = $rule($inner);
	try { adminField(static fn() => adminSave($locked, ['noantilockout' => true]), 'noantilockout');
		} catch (RuntimeException $e) { throw new RuntimeException($why . ': ' . $e->getMessage()); }
	checkAdmin(!str_contains($locked->saveXML(), 'noantilockout'), "Refused with $why");
}
$open = $rule($passAny);
adminSave($open, ['noantilockout' => true]);
checkAdmin(str_contains($open->saveXML(), '<noantilockout/>'), 'Allowed with another permitting rule');
adminSave($open, ['noantilockout' => false]);
checkAdmin(!str_contains($open->saveXML(), 'noantilockout'), 'Enabling the rule again is always allowed');
$ranged = $rule($passHttps);
adminField(static fn() => adminSave($ranged, ['noantilockout' => true]), 'noantilockout');
$listener = $rule(str_replace('destination_port="80"', 'destination_port="440" destination_port_end="450"', $passHttps));
adminSave($listener, ['noantilockout' => true]);
checkAdmin(str_contains($listener->saveXML(), '<noantilockout/>'), 'A rule covering the listener port permits management');
$unconfirmed = $rule($passAny);
adminField(static fn() => adminSave($unconfirmed, ['noantilockout' => true], new AntiLockoutGuard(static fn(): bool => false)), 'noantilockout');
adminField(static fn() => adminSave($unconfirmed, ['noantilockout' => true], new AntiLockoutGuard(static fn() => throw new RuntimeException('journal'))), 'noantilockout');
adminSave($unconfirmed, ['noantilockout' => true], new AntiLockoutGuard(static fn(): bool => true));
checkAdmin(str_contains($unconfirmed->saveXML(), '<noantilockout/>'), 'A confirmed rule permits it');
// An imported config that already disables the rule keeps it: only the transition is guarded.
$already = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>edge</hostname><webgui><noantilockout/></webgui></system></freesense>');
adminSave($already, ['noantilockout' => true, 'pagenamefirst' => true]);
checkAdmin(str_contains($already->saveXML(), '<noantilockout/>') && str_contains($already->saveXML(), '<pagenamefirst/>'),
	'An existing disabled anti-lockout rule is not re-checked');

// DNS rebinding and HSTS are applied by their owners after the commit; a failure there keeps the save and is reported.
$ran = [];
$later = new AdminAccessApplier(new SshdService(static fn() => null, static fn() => true, static fn() => true), new SshGuardService(static fn() => null),
	new SerialConsoleService(), static function () use (&$ran): void { $ran[] = 'resolver'; }, static function () use (&$ran): void {
		$ran[] = 'https';
		throw new RuntimeException('no daemon');
	});
$was = AdminAccessConfig::stored($plain);
checkAdmin($later->applySaved($was, $was) === [] && $ran === [], 'An unchanged setting reloads nothing');
$steps = $later->applySaved($was, ['nodnsrebindcheck' => true, 'webgui-hsts' => true] + $was);
checkAdmin($ran === ['resolver', 'https'] && $steps[0]->ok && $steps[0]->step === 'resolver' && !$steps[1]->ok && $steps[1]->step === 'https',
	'Changed rebinding and HSTS settings reach the resolver and the HTTPS server');

// The form against a real store: authorization and the apply step run under the lock, a failed apply saves nothing.
$directory = sys_get_temp_dir() . '/fs-admin-form-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$root = $directory . '/root';
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$store->save(str_replace('format="2.0"', 'format="2.0"', $old));
	$calls = [];
	$commandRuns = function (int $exit) use (&$calls): Closure {
		return static function (array $argv) use (&$calls, $exit): CommandOutput {
			$calls[] = implode(' ', array_slice($argv, 1));
			return new CommandOutput(str_contains(implode(' ', $argv), 'onestatus') ? 1 : $exit, '');
		};
	};
	$allow = static fn(DOMDocument $document): object => (object)['username' => 'admin'];
	$applier = static fn(int $exit): AdminAccessApplier => new AdminAccessApplier(
		new SshdService($commandRuns($exit), static fn(int $port): bool => $exit === 0, static fn(int $port): bool => true, $root),
		new SshGuardService($commandRuns(0), $root), new SerialConsoleService($root));
	$console = new ConsoleFacts(static fn(): string => 'vidconsole');
	$current = static function () use ($store, $console): array {
		return array_diff_key(AdminAccessForm::page($store->document(), $console), ['webguiPort' => 1, 'certificates' => 1, 'lockoutInterface' => 1, 'loginProtection' => 1]);
	};
	$raw = static fn(): string => (string)file_get_contents($directory . '/config.xml');
	$stored = $raw();
	$request = static function (array $change) use ($current, $schema, $server): array {
		return FormInput::read($server, $schema, json_encode($change + $current(), JSON_THROW_ON_ERROR));
	};
	// A failed secure shell apply saves nothing and says why.
	try {
		AdminAccessForm::Save->execute($store, $request(['sshport' => 2300]), $allow, $applier(1), $console);
		throw new RuntimeException('Saved although the apply failed.');
	} catch (FormError $error) {
		checkAdmin($error->status === 503 && $error->reason === 'apply_failed' && $raw() === $stored, 'A failed apply saves nothing');
	}
	// A successful save applies, saves, reports the steps and the new revision, and never leaks a path.
	$receipt = AdminAccessForm::Save->execute($store, $request(['sshport' => 2300, 'sshguard_threshold' => 90, 'pagenamefirst' => false]), $allow, $applier(0), $console);
	checkAdmin($receipt['sshport'] === 2300 && $receipt['sshguard_threshold'] === 90 && !$receipt['pagenamefirst'] && $receipt['browserTitle']['host'] === 'edge.lab.test'
		&& array_column($receipt['steps'], 'step') === ['sshguard', 'sshd'] && $receipt['revision'] === $current()['revision'], 'Saved and applied');
	checkAdmin(str_contains($raw(), '<port>2300</port>') && str_contains($raw(), '<sshguard_threshold>90</sshguard_threshold>')
		&& str_contains($raw(), '<port>8443</port>'), 'Stored under the pinned elements');
	checkAdmin(!str_contains(json_encode($receipt), $directory), 'No path in the receipt');
	// A flag-only change touches no native part and needs no command.
	$calls = [];
	AdminAccessForm::Save->execute($store, $request(['webgui-login-messages' => false]), $allow, $applier(1), $console);
	checkAdmin($calls === [] && !str_contains($raw(), '<quietlogin/>'), 'A flag-only change applies nothing');
	// A stale revision is a conflict, a refused authorization writes nothing, a refused value names its field.
	$stored = $raw();
	try {
		AdminAccessForm::Save->execute($store, ['revision' => str_repeat('0', 64)] + $request([]), $allow, $applier(0), $console);
		throw new RuntimeException('Accepted a stale revision.');
	} catch (FormError $error) {
		checkAdmin($error->status === 409 && $raw() === $stored, 'Conflict');
	}
	try {
		AdminAccessForm::Save->execute($store, $request(['pagenamefirst' => true]), static function (): void {
			throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
		}, $applier(0), $console);
		throw new RuntimeException('Saved without authorization.');
	} catch (FormError $error) {
		checkAdmin($error->status === 403 && $raw() === $stored, 'Authorization is checked under the lock');
	}
	try {
		AdminAccessForm::Save->execute($store, $request(['sshport' => 443]), $allow, $applier(0), $console);
		throw new RuntimeException('Took the webConfigurator port.');
	} catch (FormError $error) {
		checkAdmin($error->status === 422 && isset($error->fields['sshport']) && $raw() === $stored, 'A refused value names its field');
	}
	// The read operation answers the same values without a secret.
	$page = (new AdminAccessPage($console))->read($store, $store->document(), AdminAccessForm::PATH);
	checkAdmin($page->packet()['status'] === 200 && str_contains(json_encode($page->packet()['body']), '"sshport":2300'), 'Page read');
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($directory);
}

// The page and its read operation come from the catalogue, no longer from an explicit route.
$match = PageCatalog::standard()->match(AdminAccessForm::PAGE);
checkAdmin($match !== null && $match->page->id === 'system-advanced-admin' && $match->page->module === '/assets/system/admin-access.js'
	&& $match->page->readGrant === ApiPermission::AdminAccess && PageCatalog::standard()->match(AdminAccessForm::PATH) !== null, 'Catalogue page');
$lan = ['HTTPS'=>'on','SERVER_ADDR'=>'192.0.2.1','SERVER_PORT'=>'443','HTTP_HOST'=>'192.0.2.1','REMOTE_ADDR'=>'192.0.2.2'];
$prefix = dirname(__DIR__) . '/src/usr/local';
foreach (['/overview'=>200, AdminAccessForm::PATH=>403, '/api/v1/session/sign-in'=>405] as $path => $status) {
	$fields = LanManagementRead::parameters($lan + ['REQUEST_URI'=>$path,'REQUEST_METHOD'=>$status === 405 ? 'POST' : 'GET']);
	$response = LanManagementRead::dispatch($fields, $prefix, static fn() => throw new RuntimeException('Unexpected protected call.'))->packet();
	checkAdmin($response['status'] === $status, 'Paired management route limit');
	if ($status === 200) checkAdmin(!str_contains($response['body'], 'data-local-sign-in') && str_contains($response['body'], 'autocomplete="off"'), 'Paired sign-in privacy');
}
checkAdmin(ManagementRoute::resolve('/api/v1/session/sign-in')->method() === 'POST', 'Local sign-in uses registered POST');
foreach (['127.0.0.1', '192.0.2.7', '2001:db8::7'] as $peer) {
	AdminAccessSettings::recordLogin($document, 'admin', $peer);
}
try {
	AdminAccessSettings::recordLogin($document, 'admin', 'not-an-address');
	checkAdmin(false, 'A malformed peer must be refused');
} catch (InvalidArgumentException) {
}
// API key sign-in on the local page: additive optional element, absent means off, nothing else changes.
$keyDoc =
	ConfigurationDocument::parse(
	'<freesense format="2.0"><system><hostname>edge</hostname><webgui><protocol>https</protocol></webgui></system><restapi><enable/></restapi></freesense>');
$keyOff = AdminAccessSettings::draft($keyDoc);
checkAdmin($keyOff['webgui-api-key-sign-in'] === false && AdminAccessSettings::keySignInEnabled(static fn() => $keyDoc) === false, 'API key sign-in defaults off');
$keyBefore = $keyDoc->saveXML();
$keyOn = adminSave($keyDoc, ['webgui-api-key-sign-in' => true]);
checkAdmin($keyOn['webgui-api-key-sign-in'] === true && !$keyOn['pagenamefirst'] && AdminAccessSettings::keySignInEnabled(static fn() => $keyDoc), 'API key sign-in saved');
checkAdmin(substr_count($keyDoc->saveXML(), '<apikeysignin/>') === 1 && str_contains($keyDoc->saveXML(), '<restapi><enable/></restapi>'), 'API key sign-in element is additive');
adminSave($keyDoc, ['webgui-api-key-sign-in' => false]);
checkAdmin(AdminAccessSettings::draft($keyDoc) === $keyOff && $keyDoc->saveXML() === $keyBefore, 'API key sign-in round trip is byte-identical');
checkAdmin(AdminAccessSettings::keySignInEnabled(static fn() => throw new RuntimeException('unreadable')) === false, 'Unreadable configuration answers off');
checkAdmin(($keyField = AdminAccessForm::Save->schema()['fields']['webgui-api-key-sign-in'])['type'] === 'boolean' && $keyField['required'] === true, 'API key sign-in form field');
$marker = static fn(bool $on, bool $local): string => (function () use ($on, $local, $prefix): string {
	$file = ManagementRoute::Shell->publicFile();
	return ManagementResponse::asset($prefix, $file, localSignIn: $local, keySignIn: $on)->packet()['body'];
})();
checkAdmin(str_contains($marker(false, true), '<form id="credentials" data-local-sign-in') && !str_contains($marker(false, true), 'data-key-sign-in'),
	'Local page without key sign-in');
checkAdmin(str_contains($marker(true, true), '<form id="credentials" data-local-sign-in data-key-sign-in'), 'Local page with key sign-in');
checkAdmin(!str_contains($marker(true, false), 'data-key-sign-in') && !str_contains($marker(true, false), 'data-local-sign-in'), 'Non-local page never carries the markers');
$lanOn = LanManagementRead::dispatch(LanManagementRead::parameters($lan + ['REQUEST_URI'=>'/overview','REQUEST_METHOD'=>'GET']), $prefix,
	static fn() => throw new RuntimeException('Unexpected protected call.'))->packet();
checkAdmin(!str_contains($lanOn['body'], 'data-key-sign-in'), 'Paired page keeps the key form without markers');
echo "Admin Access: 1.2 import and byte-stable save, validation, anti-lockout guard, applied save with rollback, title overrides, grants, catalogue page and paired LAN boundary passed.\n";
