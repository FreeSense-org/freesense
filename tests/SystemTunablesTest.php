<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\System\SystemTunableForm;
use FreeSense\Http\System\SystemTunablesPage;
use FreeSense\System\Sysctl\AppliedTunables;
use FreeSense\System\Sysctl\ApplyOutcome;
use FreeSense\System\Sysctl\Sensitivity;
use FreeSense\System\Sysctl\SysctlApplier;
use FreeSense\System\Sysctl\SysctlKernel;
use FreeSense\System\Sysctl\SysctlSafety;
use FreeSense\System\Sysctl\Tunable;
use FreeSense\System\Sysctl\TunableBootGuard;
use FreeSense\System\Sysctl\TunableDefaults;
use FreeSense\System\Sysctl\TunableName;
use FreeSense\System\Sysctl\TunableService;
use FreeSense\System\Sysctl\TunableStore;
use FreeSense\System\Sysctl\TunableValue;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/SysctlFakeHost.php';

function tunCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function tunField(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		tunCheck($error->field === $field, "Expected the error on $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a field error on $field.");
}

// 1. Name and value boundaries.
$longName = 'a.' . str_repeat('b', 126);
tunCheck(strlen($longName) === 128 && TunableName::parse($longName)->value === $longName, 'A 128 byte name is accepted.');
foreach ([str_repeat('a', 129) . '.b', '', 'nodot', '.leading', 'trailing.', 'a..b', 'net inet.x', 'net.inet;rm', "net.inet\n.x", 'net/inet.x', 'ne\u{e9}.x'] as $bad) {
	tunField(static fn() => TunableName::parse($bad), 'tunable');
}
foreach (['net.inet.tcp.blackhole', 'Vfs.read_max', 'kern.corefile', 'a.b%c-d_e'] as $good) {
	tunCheck(TunableName::parse($good)->value === $good, "$good must be accepted.");
}
tunCheck(TunableValue::parse(str_repeat('1', 256))->value === str_repeat('1', 256), 'A 256 byte value is accepted.');
foreach ([str_repeat('1', 257), '', 'two words', 'a=b', 'a;b', "1\n", "a'b", '$(x)'] as $bad) {
	tunField(static fn() => TunableValue::parse($bad), 'value');
}
foreach (['1', '-1', '/root/%N.core', '1.5', 'default'] as $good) {
	tunCheck(TunableValue::parse($good)->value === $good, "$good must be accepted.");
}
tunCheck(TunableValue::parse('default')->isDefault() && !TunableValue::parse('Default')->isDefault(), 'Only the lowercase word means default.');
tunField(static fn() => new Tunable(TunableName::parse('a.b'), TunableValue::parse('1'), "two\nlines"), 'descr');
tunField(static fn() => new Tunable(TunableName::parse('a.b'), TunableValue::parse('1'), str_repeat('x', 257)), 'descr');
tunCheck((new Tunable(TunableName::parse('a.b'), TunableValue::parse('1'), str_repeat('x', 256)))->id() === md5('a.b'), 'The id is derived from the name.');

// 2. Safety rules: deny list, sensitive prefixes, core file location.
$safety = new SysctlSafety();
$assess = static fn(string $name, string $value = '1'): Sensitivity => $safety->assess(TunableName::parse($name), TunableValue::parse($value))->level;
foreach (['kern.securelevel', 'kern.module_path', 'kern.init_path', 'kern.geom.debugflags', 'security.jail.jailed', 'debug.kdb.break'] as $name) {
	tunCheck($assess($name) === Sensitivity::Refused, "$name must be refused.");
}
foreach (['net.inet.ip.forwarding', 'net.inet6.ip6.forwarding', 'net.pf.request_maxcount', 'net.link.bridge.pfil_member', 'kern.ipc.maxsockbuf',
	'vm.overcommit', 'net.isr.dispatch', 'security.bsd.see_other_uids'] as $name) {
	tunCheck($assess($name) === Sensitivity::NeedsAcknowledgement, "$name needs an acknowledgement.");
}
tunCheck($assess('net.inet.tcp.blackhole') === Sensitivity::Allowed && $assess('net.inet.ip.forwardingx') === Sensitivity::Allowed, 'Ordinary and look-alike names are allowed.');
tunCheck($assess('kern.corefile', '/root/%N.core') === Sensitivity::NeedsAcknowledgement && $assess('kern.corefile', '/var/crash/%N.core') === Sensitivity::NeedsAcknowledgement
	&& $assess('kern.corefile', 'default') === Sensitivity::NeedsAcknowledgement, 'An allowed core file location needs an acknowledgement.');
foreach (['/tmp/%N.core', '/root/../etc/x', '/root//x', '/root/', 'core', '/var/crashx/a'] as $path) {
	tunCheck($assess('kern.corefile', $path) === Sensitivity::Refused, "kern.corefile=$path must be refused.");
}

// 3. Defaults catalogue.
$defaults = new TunableDefaults();
tunCheck(count($defaults->all()) === 41 && $defaults->value('net.inet.tcp.blackhole') === '2' && $defaults->value('kern.shutdown.secure_halt') === null
	&& (new TunableDefaults(true))->value('kern.shutdown.secure_halt') === '1', 'The default list holds the audited 1.2 values per architecture.');
foreach (['hw.syscons.kbd_reboot', 'kern.ipc.mb_use_ext_pgs', 'vfs.zfs.txg.timeout', 'kern.vt.enable_bell', 'net.pf.request_maxcount'] as $retired) {
	tunCheck($defaults->value($retired) === null, "$retired belongs to another owner or is retired.");
}

// 4. Store: a 1.2 fixture reads, saves and leaves every other section byte for byte.
$tail = '<interfaces><lan><enable/><if>em0</if></lan></interfaces><filter><rule><descr>keep &amp; hold</descr></rule></filter><other>keep</other>';
$fixture = '<freesense format="2.0"><system><hostname>fw</hostname></system><sysctl>'
	. '<item><tunable>net.inet.udp.blackhole</tunable><value>0</value><descr>Printer &amp;amp; queue</descr></item>'
	. '<item><tunable>vfs.read_max</tunable><value>default</value><descr></descr></item>'
	. '<item><tunable>net.inet.tcp.blackhole</tunable><value>1</value><descr></descr></item>'
	. '<item><tunable>bad name</tunable><value>1</value></item></sysctl>' . $tail . '</freesense>';
$doc = ConfigurationDocument::parse($fixture);
$store = new TunableStore($doc);
$names = array_map(static fn(Tunable $t): string => $t->name->value, $store->all());
tunCheck($names === ['net.inet.udp.blackhole', 'vfs.read_max', 'net.inet.tcp.blackhole'], 'An invalid imported item is left out of the list.');
tunCheck($store->all()[0]->description === 'Printer & queue', 'A 1.2 description (escaped once, then by XML) decodes to the text the administrator typed.');
$sectionBytes = static function (DOMDocument $d, string $tag): string {
	return $d->saveXML((new DOMXPath($d))->query('/freesense/' . $tag)->item(0));
};
$before = [];
foreach (['system', 'interfaces', 'filter', 'other'] as $tag) {
	$before[$tag] = $sectionBytes($doc, $tag);
}
$store->put(new Tunable(TunableName::parse('kern.randompid'), TunableValue::parse('400'), 'Pid <b>range</b> & more'));
$store->put(new Tunable(TunableName::parse('net.inet.tcp.blackhole'), TunableValue::parse('2'), ''), TunableName::parse('net.inet.tcp.blackhole'));
$store->remove(TunableName::parse('vfs.read_max'));
$reloaded = ConfigurationDocument::parse($doc->saveXML());
foreach ($before as $tag => $bytes) {
	tunCheck($sectionBytes($reloaded, $tag) === $bytes, "Section $tag must be unchanged after a tunable save.");
}
$after = new TunableStore($reloaded);
tunCheck(array_map(static fn(Tunable $t): string => $t->name->value, $after->all()) === ['kern.randompid', 'net.inet.tcp.blackhole',
	'net.inet.udp.blackhole'], 'Items stay in natural name order.');
tunCheck($after->find(TunableName::parse('kern.randompid'))->description === 'Pid <b>range</b> & more', 'A description round trips through the 1.2 escaping.');
tunCheck(str_contains($sectionBytes($reloaded, 'sysctl'), '<tunable>bad name</tunable>'), 'An item that fails validation stays in the file.');
tunCheck($store->revision() === $after->revision() && $store->revision() !== (new TunableStore(ConfigurationDocument::parse($fixture)))->revision(),
	'The revision follows the content.');
$empty = ConfigurationDocument::parse('<freesense format="2.0"><other>keep</other></freesense>');
(new TunableStore($empty))->put(new Tunable(TunableName::parse('a.b'), TunableValue::parse('1')));
tunCheck(str_contains($empty->saveXML(), '<sysctl><item><tunable>a.b</tunable><value>1</value><descr></descr></item></sysctl>'), 'The sysctl section is created when needed.');
$full = ConfigurationDocument::parse('<freesense format="2.0"/>');
$fullStore = new TunableStore($full);
for ($i = 0; $i < TunableStore::MAX_ITEMS; ++$i) {
	$fullStore->put(new Tunable(TunableName::parse('a.n' . $i), TunableValue::parse('1')));
}
tunField(static fn() => $fullStore->put(new Tunable(TunableName::parse('a.over'), TunableValue::parse('1'))), 'tunable');

// 5. Applier: argv, order, read-back failure, restore, optional skip.
$host = new SysctlFakeHost();
$kernel = new SysctlKernel($host(...));
tunCheck($kernel->read('net.inet.tcp.blackhole') === '2' && $kernel->read('nope.x') === null, 'read() returns the value or null.');
tunCheck($kernel->state('kern.ostype') === \FreeSense\System\Sysctl\OidState::ReadOnly && $kernel->state('nope.x') === \FreeSense\System\Sysctl\OidState::Unknown
	&& $kernel->state('kern.randompid') === \FreeSense\System\Sysctl\OidState::Writable, 'state() tells unknown, read-only and writable.');
tunCheck($kernel->readMany(['kern.randompid', 'nope.x', 'net.inet.tcp.blackhole']) === ['kern.randompid' => '347', 'net.inet.tcp.blackhole' => '2'],
	'readMany() skips absent names.');
$host->calls = [];
$applier = new SysctlApplier($kernel);
$outcomes = $applier->apply(['net.inet.tcp.blackhole' => '1'], ['net.inet.udp.blackhole' => '1', 'net.inet.tcp.blackhole' => '9', 'absent.default' => '3']);
$status = array_column(array_map(static fn(ApplyOutcome $o): array => $o->toArray(), $outcomes), 'status', 'name');
tunCheck($status === ['net.inet.udp.blackhole' => 'unchanged', 'absent.default' => 'skipped', 'net.inet.tcp.blackhole' => 'applied'],
	'Defaults run first, a required name overrides a default, an absent default is skipped.');
tunCheck($host->writes() === ['net.inet.tcp.blackhole=1'], 'Only a differing value is written, as one name=value argument.');
tunCheck($host->calls[0] === ['/sbin/sysctl', '-n', 'net.inet.udp.blackhole'] && in_array(['/sbin/sysctl', 'net.inet.tcp.blackhole=1'], $host->calls, true), 'Exact argv vectors.');
// A write that exits non-zero is a failure and the old value stays.
$host->rejectWrites = ['kern.randompid'];
$out = $applier->apply(['kern.randompid' => '500']);
tunCheck($out[0]->failed() && $host->oids['kern.randompid']['value'] === '347' && str_contains($out[0]->message, 'refused'), 'A refused write is reported and nothing changes.');
$host->rejectWrites = [];
// A write the kernel accepts but does not keep fails the read-back and the previous value is restored.
$host->ignoreWrites = ['kern.randompid'];
$host->calls = [];
$out = $applier->apply(['kern.randompid' => '500']);
tunCheck($out[0]->failed() && str_contains($out[0]->message, 'did not keep') && $host->writes() === ['kern.randompid=500'], 'A value the kernel did not keep fails the read-back.');
$host->ignoreWrites = [];
// A write that changes the value to something else is restored.
$host->oids['kern.randompid']['value'] = '347';
$flaky = new SysctlFakeHost();
$flakyKernel = new SysctlKernel(static function (array $argv) use ($flaky): \FreeSense\System\CommandOutput {
	$result = $flaky($argv);
	if (count($argv) === 2 && $argv[1] === 'net.inet.tcp.blackhole=1') {
		$flaky->oids['net.inet.tcp.blackhole']['value'] = '0';
	}
	return $result;
});
$out = (new SysctlApplier($flakyKernel))->apply(['net.inet.tcp.blackhole' => '1']);
tunCheck($out[0]->failed() && $flaky->oids['net.inet.tcp.blackhole']['value'] === '2' && str_contains($out[0]->message, 'previous value was kept'),
	'A changed read-back restores the previous value.');
tunCheck((new SysctlApplier($kernel))->apply(['absent.required' => '1'])[0]->failed(), 'A required name the kernel lacks fails.');
// The kernel keeps its own bits of the entropy harvest mask (pure hardware sources): that is not a failed write.
$harvest = new SysctlFakeHost();
$harvest->oids['kern.random.harvest.mask'] = ['value' => '8389119', 'writable' => true];
$harvestKernel = new SysctlKernel(static function (array $argv) use ($harvest): \FreeSense\System\CommandOutput {
	$result = $harvest($argv);
	if (count($argv) === 2 && str_starts_with($argv[1], 'kern.random.harvest.mask=')) {
		$harvest->oids['kern.random.harvest.mask']['value'] = (string)((int)$harvest->oids['kern.random.harvest.mask']['value'] | 8388608);
	}
	return $result;
});
$harvestApplier = new SysctlApplier($harvestKernel);
tunCheck($harvestApplier->apply(['kern.random.harvest.mask' => '351'])[0]->status === 'applied' && $harvest->oids['kern.random.harvest.mask']['value'] === '8388959',
	'The kernel-owned harvest bits do not fail the apply.');
tunCheck($harvestApplier->apply(['kern.random.harvest.mask' => '351'])[0]->status === 'unchanged', 'Applying the same harvest mask again changes nothing.');
$harvest->ignoreWrites = ['kern.random.harvest.mask'];
$harvest->oids['kern.random.harvest.mask']['value'] = '8388608';
tunCheck($harvestApplier->apply(['kern.random.harvest.mask' => '351'])[0]->failed(), 'A harvest mask without the wanted bits still fails.');
tunCheck(SysctlKernel::same('01', '1') && SysctlKernel::same('1', '1') && !SysctlKernel::same('2', '1') && !SysctlKernel::same('a', 'b'), 'Numbers compare as numbers.');
$unavailable = new SysctlKernel(static fn(array $argv) => throw new RuntimeException('no sysctl'));
tunCheck($unavailable->read('a.b') === null && $unavailable->state('a.b') === null && $unavailable->readMany(['a.b']) === []
	&& !$unavailable->write('a.b', '1'), 'A missing executable reports "cannot ask".');

// 6. Service: save, list, apply, ledger, boot guard.
$dir = sys_get_temp_dir() . '/fs20-tunables-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$config = new ConfigurationStore($dir);
	$config->initialize();
	$config->save($fixture);
	$host = new SysctlFakeHost();
	$kernel = new SysctlKernel($host(...));
	$service = new TunableService($kernel, new SysctlSafety(), new SysctlApplier($kernel), new TunableDefaults(), $dir);
	$edit = static function (callable $change) use ($config): array {
		return $config->editDocument(static fn(DOMDocument $d): array => $change($d));
	};
	$snap = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->snapshot($d));
	tunCheck($snap['pending'] === true && $snap['bootSkip'] === null && $snap['kernelAvailable'] === true
		&& $snap['maxCustom'] === TunableStore::MAX_ITEMS, 'A fresh system has changes waiting.');
	tunCheck($snap['rows'][0]['name'] === 'net.inet.tcp.blackhole' && $snap['rows'][0]['state'] === 'custom' && $snap['rows'][0]['running'] === '2'
		&& $snap['rows'][1]['name'] === 'net.inet.udp.blackhole' && $snap['rows'][2]['name'] === 'vfs.read_max' && $snap['rows'][2]['usesDefault'] === true
		&& $snap['rows'][2]['value'] === '32' && $snap['rows'][3]['state'] === 'default', 'Custom rows come first, then the untouched defaults.');
	tunCheck(count($snap['rows']) === 41, 'A custom entry replaces its default row.');
	$rev = $snap['revision'];
	$save = static fn(?string $id, string $name, string $value, string $descr = '', bool $ack = false, ?string $revision = null): array =>
		$edit(static fn(DOMDocument $d): array => $service->save($d, $revision ?? (new TunableStore($d))->revision(), $id, $name, $value, $descr, $ack));
	// Field errors.
	tunField(static fn() => $save(null, 'nope.unknown', '1'), 'tunable');
	tunField(static fn() => $save(null, 'kern.ostype', 'x'), 'tunable');
	tunField(static fn() => $save(null, 'kern.securelevel', '2'), 'tunable');
	tunField(static fn() => $save(null, 'net.inet.ip.forwarding', '0'), 'acknowledge');
	tunField(static fn() => $save(null, 'net.inet.tcp.blackhole', '2'), 'tunable');
	tunField(static fn() => $save(null, 'kern.randompid', 'a b'), 'value');
	tunField(static fn() => $save('0123456789abcdef0123456789abcdef', 'kern.randompid', '1'), 'tunable');
	try {
		$save(null, 'kern.randompid', '1', '', false, str_repeat('0', 64));
		throw new RuntimeException('A stale revision must be refused.');
	} catch (DomainException) {
	}
	$ok = $save(null, 'net.inet.ip.forwarding', '1', 'Router', true);
	tunCheck($ok['id'] === md5('net.inet.ip.forwarding'), 'A sensitive setting saves once acknowledged.');
	$ok = $save(md5('kern.randompid'), 'kern.randompid', '400', 'Pids');
	tunCheck($ok['id'] === md5('kern.randompid'), 'Editing a built-in default creates a custom entry.');
	$renamed = $save(md5('kern.randompid'), 'net.inet.tcp.recvspace', '70000');
	$names = array_map(static fn(Tunable $t): string => $t->name->value, (new TunableStore($config->document()))->all());
	tunCheck($renamed['id'] === md5('net.inet.tcp.recvspace') && !in_array('kern.randompid', $names, true)
		&& in_array('net.inet.tcp.recvspace', $names, true), 'Editing a custom entry may rename it.');
	$edit(static fn(DOMDocument $d): array => $service->remove($d, (new TunableStore($d))->revision(), md5('net.inet.tcp.recvspace')));
	$save(null, 'kern.randompid', '400', 'Pids');
	tunField(static fn() => $edit(static fn(DOMDocument $d): array => $service->remove($d, (new TunableStore($d))->revision(), md5('vfs.nothing'))), 'id');
	tunField(static fn() => $edit(static fn(DOMDocument $d): array => $service->remove($d, (new TunableStore($d))->revision(), md5('kern.corefile'))), 'id');
	$kernelBlind = new TunableService(new SysctlKernel(static fn(array $argv) => throw new RuntimeException('x')), new SysctlSafety(),
		new SysctlApplier($kernel), new TunableDefaults(), $dir);
	tunField(static fn() => $edit(static fn(DOMDocument $d): array => $kernelBlind->save($d, (new TunableStore($d))->revision(), null, 'kern.randompid', '5', '', false)), 'tunable');
	tunCheck($host->writes() === [], 'Saving never touches the kernel.');

	// Apply: defaults, then custom values, each verified; the ledger clears the notice.
	$host->calls = [];
	$result = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->apply($d, (new TunableStore($d))->revision()));
	tunCheck($result['failures'] === [] && $result['applied'] >= 3, 'Apply sets the changed values.');
	tunCheck($host->oids['net.inet.udp.blackhole']['value'] === '0' && $host->oids['net.inet.tcp.blackhole']['value'] === '1'
		&& $host->oids['kern.randompid']['value'] === '400' && $host->oids['net.inet.ip.forwarding']['value'] === '1', 'Custom values override defaults.');
	tunCheck(!in_array('net.inet.udp.blackhole=1', $host->writes(), true), 'A default that a custom value overrides is not written first.');
	$order = array_values(array_filter(array_map(static fn(string $w): string => explode('=', $w)[0], $host->writes())));
	tunCheck($order === array_values(array_unique($order)), 'Every name is written at most once.');
	tunCheck($config->withLockedDocument(static fn(DOMDocument $d): array => $service->snapshot($d))['pending'] === false, 'The notice clears after Apply.');
	$after = $edit(static fn(DOMDocument $d): array => $service->remove($d, (new TunableStore($d))->revision(), md5('net.inet.udp.blackhole')));
	tunCheck($config->withLockedDocument(static fn(DOMDocument $d): array => $service->snapshot($d))['pending'] === true, 'Deleting a custom tunable makes Apply pending again.');
	$result = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->apply($d, (new TunableStore($d))->revision()));
	tunCheck($host->oids['net.inet.udp.blackhole']['value'] === '1', 'Deleting a custom tunable restores the built-in default on Apply.');
	try {
		$config->withLockedDocument(static fn(DOMDocument $d): array => $service->apply($d, str_repeat('1', 64)));
		throw new RuntimeException('Apply of a stale revision must be refused.');
	} catch (DomainException) {
	}
	// A failure is recorded and shown, and does not hide behind a cleared notice.
	$host->ignoreWrites = ['kern.randompid'];
	$edit(static fn(DOMDocument $d): array => $service->save($d, (new TunableStore($d))->revision(), md5('kern.randompid'), 'kern.randompid', '401', '', false));
	$result = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->apply($d, (new TunableStore($d))->revision()));
	tunCheck(count($result['failures']) === 1 && $result['failures'][0]['name'] === 'kern.randompid', 'A refused value is listed.');
	$snap = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->snapshot($d));
	tunCheck($snap['failures'][0]['name'] === 'kern.randompid' && $host->oids['kern.randompid']['value'] === '400', 'The failure stays visible and the old value stays.');
	$host->ignoreWrites = [];

	// Boot: custom values last; marker; recovery switches.
	$guard = new TunableBootGuard($dir);
	tunCheck($guard->skipReason() === null && !is_file($dir . '/' . TunableBootGuard::UNFINISHED), 'No marker before boot.');
	$host->oids['kern.randompid']['value'] = '347';
	$boot = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->boot($d, false));
	tunCheck($boot['customSkipped'] === null && $host->oids['kern.randompid']['value'] === '401'
		&& !is_file($dir . '/' . TunableBootGuard::UNFINISHED), 'Boot applies custom values and removes its marker.');
	file_put_contents($dir . '/' . TunableBootGuard::UNFINISHED, 'x');
	$host->oids['kern.randompid']['value'] = '347';
	$boot = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->boot($d, false));
	tunCheck($boot['customSkipped'] !== null && str_contains($boot['customSkipped'], 'did not finish') && $host->oids['kern.randompid']['value'] === '347'
		&& is_file($dir . '/' . TunableBootGuard::UNFINISHED), 'An unfinished boot marker skips custom values and stays for the administrator to see.');
	tunCheck($config->withLockedDocument(static fn(DOMDocument $d): array => $service->snapshot($d))['bootSkip'] !== null, 'The page shows why custom tunables were skipped.');
	$config->withLockedDocument(static fn(DOMDocument $d): array => $service->apply($d, (new TunableStore($d))->revision()));
	tunCheck($guard->skipReason() === null && $host->oids['kern.randompid']['value'] === '401', 'A manual Apply acknowledges the marker.');
	$guard->disable();
	tunCheck(str_contains((string)$guard->skipReason(), 'skip-custom-tunables'), 'The administrator switch is honoured.');
	$host->oids['kern.randompid']['value'] = '347';
	$boot = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->boot($d, false));
	tunCheck($boot['customSkipped'] !== null && $host->oids['kern.randompid']['value'] === '347'
		&& $host->oids['net.inet.udp.blackhole']['value'] === '1', 'Defaults still apply while custom values are skipped.');
	$guard->enable();
	$boot = $config->withLockedDocument(static fn(DOMDocument $d): array => $service->boot($d, true));
	tunCheck(str_contains((string)$boot['customSkipped'], 'rc.conf') && $host->oids['kern.randompid']['value'] === '347', 'The rc.conf switch skips custom values.');
	tunCheck((new AppliedTunables($dir))->read() !== null, 'The ledger is stored.');

	// 7. Form: schema, transport validation, execute with an injected service, authorization and error mapping.
	foreach (SystemTunableForm::cases() as $form) {
		tunCheck($form->permission() === ApiPermission::EditSystemTunables && str_starts_with($form->path(), SystemTunableForm::PATH), $form->value . ' is registered under its page.');
		tunCheck($form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0], $form->value . ' declares its request limit.');
	}
	$submit = static function (SystemTunableForm $form, array $body, ?Closure $authorize = null) use ($config, $service): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($config, $values, $authorize ?? static fn() => null, $service);
	};
	$revision = static fn(): string => (new TunableStore($config->document()))->revision();
	$create = static fn(array $over = []): array => $over + ['revision' => $revision(), 'tunable' => 'net.inet.tcp.recvspace', 'value' => '70001',
		'descr' => '', 'acknowledge' => false];
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			tunCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['tunable' => 'nope.unknown'])), 422, 'tunable');
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['tunable' => 'kern.securelevel'])), 422, 'tunable');
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['tunable' => 'net.link.x', 'value' => '1'])), 422, 'tunable');
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['tunable' => 'net.link.ether.inet.log_arp_movements', 'value' => '0'])), 422, 'acknowledge');
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['value' => 'bad value'])), 422, 'value');
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['value' => ''])), 422, 'value');
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['descr' => "a\nb"])), 422, 'descr');
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['extra' => 1])), 422);
	$reject(fn() => $submit(SystemTunableForm::Create, $create(['revision' => str_repeat('2', 64)])), 409);
	$reject(fn() => $submit(SystemTunableForm::Create, $create(), static fn() => throw new FormError(403, 'forbidden', 'Access withdrawn.')), 403);
	$reject(fn() => $submit(SystemTunableForm::Remove, ['revision' => $revision(), 'id' => 'ZZ']), 422, 'id');
	$saved = $submit(SystemTunableForm::Create, $create());
	tunCheck($saved['id'] === md5('net.inet.tcp.recvspace'), 'Create answers with the id.');
	$saved = $submit(SystemTunableForm::Edit, $create(['id' => md5('net.inet.tcp.recvspace'), 'value' => '70002']));
	tunCheck((new TunableStore($config->document()))->find(TunableName::parse('net.inet.tcp.recvspace'))->value->value === '70002', 'Edit changes the value.');
	$applied = $submit(SystemTunableForm::Apply, ['revision' => $revision()]);
	tunCheck($applied['failures'] === [] && $applied['message'] === 'The tunables were applied and verified.'
		&& $host->oids['net.inet.tcp.recvspace']['value'] === '70002', 'The Apply command applies and reports.');
	$removed = $submit(SystemTunableForm::Remove, ['revision' => $revision(), 'id' => md5('net.inet.tcp.recvspace')]);
	tunCheck(isset($removed['revision']), 'Remove answers with the revision.');
	$doc = $config->document();
	$page = (new SystemTunablesPage($service))->read($config, $doc, SystemTunableForm::PATH);
	tunCheck($page->packet()['status'] === 200 && isset($page->packet()['body']['data']['rows'])
		&& (new SystemTunablesPage($service))->read($config, $doc, SystemTunableForm::PATH . '/edit')->packet()['status'] === 404,
		'The reader serves the list only.');
	$schema = SystemTunableForm::Apply->schema();
	tunCheck(isset($schema['confirmation']), 'Apply asks for confirmation.');

	// 8. Grants and routes: the page grant, the write grant, scopes, 401/403 before any read, the catalogue wiring.
	$page = 'page-system-advanced-sysctl';
	tunCheck(ApiPermission::SystemTunables->permits([$page], []) && ApiPermission::EditSystemTunables->permits([$page], [])
		&& !ApiPermission::EditSystemTunables->permits([$page], [], true) && !ApiPermission::EditSystemTunables->permits([$page, 'user-config-readonly'], [])
		&& !ApiPermission::SystemTunables->permits(['page-system-advanced-network'], []) && !ApiPermission::SystemTunables->permits(['page-system-advanced-admin'], [])
		&& ApiPermission::SystemTunables->permits([$page], ['system.settings:read']) && !ApiPermission::EditSystemTunables->permits([$page], ['system.settings:read'])
		&& !ApiPermission::SystemTunables->permits([$page], ['interfaces:read']), 'The pinned grant, scope and read-only rules govern the page.');
	$prefix = dirname(__DIR__) . '/src/usr/local';
	$secret = str_repeat('C', 43);
	$routeDir = sys_get_temp_dir() . '/fs20-tunables-routes-' . bin2hex(random_bytes(8));
	mkdir($routeDir, 0700);
	try {
		$users = ['reader' => [$page], 'plain' => ['page-system-advanced-network']];
		$xml = '<freesense format="2.0"><system>';
		$keys = '';
		$n = 0;
		foreach ($users as $name => $grants) {
			$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
				. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
			$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
		}
		$routeStore = new ConfigurationStore($routeDir);
		$routeStore->initialize();
		$routeStore->save($xml . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
		$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
		$router = new ManagementRouter($prefix, $routeDir, '', '', 0);
		$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
			$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
			if ($user !== null) {
				$server['HTTP_AUTHORIZATION'] = $bearer($user);
			}
			return $router->dispatch($server)->packet();
		};
		tunCheck(ManagementRoute::resolve('/system/advanced/tunables') === ManagementRoute::Shell
			&& ManagementRoute::resolve('/api/v1/system/advanced/tunables') === ManagementRoute::CatalogData
			&& ManagementRoute::resolve('/assets/system/tunables.js') === ManagementRoute::CatalogAsset, 'The page resolves through the catalogue.');
		tunCheck($call('GET', '/system/advanced/tunables')['status'] === 200 && $call('GET', '/assets/system/tunables.js')['status'] === 200,
			'The shell and the module need no credential.');
		tunCheck($call('GET', '/api/v1/system/advanced/tunables')['status'] === 401, 'An unauthenticated read answers 401.');
		$denied = $call('GET', '/api/v1/system/advanced/tunables', 'plain');
		tunCheck($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant answers 403 and no data.');
		$list = $call('GET', '/api/v1/system/advanced/tunables', 'reader');
		tunCheck($list['status'] === 200 && isset($list['body']['data']['rows']) && count($list['body']['data']['rows']) >= 40, 'The grant reads the merged list.');
		tunCheck($call('GET', '/api/v1/system/advanced/tunables?x=1', 'reader')['status'] === 400, 'The list refuses a query.');
		foreach (SystemTunableForm::cases() as $form) {
			$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
			tunCheck($put['status'] === 403 && !isset($put['body']['data']), $form->value . ' must answer 403 without the grant.');
			try {
				$forged = $call('PUT', $form->path(), 'reader', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
				tunCheck($forged['status'] !== 200, $form->value . ' with an empty body must not succeed.');
			} catch (FormError $refused) {
				tunCheck($refused->status === 400 || $refused->status === 422, $form->value . ' with an empty body is refused as malformed.');
			}
		}
		$visible = ManagementRouter::systemCommands();
		tunCheck(isset($visible['createSystemTunable'], $visible['applySystemTunables'], $visible['saveAdvancedNetwork']), 'The commands are registered with the router.');
	} finally {
		foreach (glob($routeDir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
			is_file($file) && unlink($file);
		}
		rmdir($routeDir);
	}
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	rmdir($dir);
}
echo "System Tunables checks passed.\n";
