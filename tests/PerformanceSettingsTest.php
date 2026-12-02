<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\System\PerformanceForm;
use FreeSense\Http\System\PerformancePage;
use FreeSense\Network\Nic\NicBootFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\Performance\CryptoPlan;
use FreeSense\System\Performance\HardwareDetector;
use FreeSense\System\Performance\HardwareFacts;
use FreeSense\System\Performance\KernelModules;
use FreeSense\System\Performance\PerformanceApplier;
use FreeSense\System\Performance\PerformanceLoader;
use FreeSense\System\Performance\PerformanceSettings;
use FreeSense\System\Sysctl\SysctlApplier;
use FreeSense\System\Sysctl\SysctlKernel;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/FakeSystemFacts.php';
require __DIR__ . '/SysctlFakeHost.php';

function perfCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function perfField(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		perfCheck($error->field === $field, "Expected the error on $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Expected a field error on $field.");
}

// 1. Detection from synthetic kernel facts.
$intel = ['hw.model' => 'Intel(R) Xeon(R) CPU E3-1230', 'hw.machine' => 'amd64', 'kern.vm_guest' => 'none', 'hw.ncpu' => 2,
	'dev.cpufreq.0.freq_driver' => 'hwpstate_intel0', 'dev.hwpstate_intel.0.epp' => 50, 'machdep.hwpstate_pkg_ctrl' => 1, 'vm.pmap.pti' => 0,
	'hw.mds_disable_state' => 'inactive', 'kern.features.rss' => 1, 'net.isr.numthreads' => 1, 'kern.ipc.nmbclusters' => 500000];
$files = ['/boot/kernel/aesni.ko', '/boot/kernel/ossl.ko', '/boot/kernel/cryptodev.ko', '/boot/kernel/coretemp.ko', '/boot/kernel/ipsecmb.ko',
	'/boot/modules/ccp.ko', '/boot/firmware/intel-ucode.bin'];
$exists = static fn(string $path): bool => in_array($path, $files, true);
$detect = static fn(array $values, array $kenv = [], ?array $present = null): HardwareFacts => (new HardwareDetector(
	(static function () use ($values, $kenv) { $f = new FakeSystemFacts($values); $f->kenv = $kenv; return $f; })(),
	$present === null ? $exists : static fn(string $path): bool => in_array($path, $present, true)))->detect();
$hw = $detect($intel);
perfCheck($hw->vendor === 'intel' && !$hw->virtual && $hw->hwpstate === 'intel' && $hw->hwpstateSupported() && $hw->epp === 50 && $hw->cpuCount === 2
	&& $hw->hasPti() && $hw->pti === '0' && $hw->mdsState === 'inactive' && $hw->rss && $hw->netisrThreads === 1 && $hw->nmbclusters === 500000
	&& $hw->pkgCtrl === '1' && $hw->microcodeFile === '/boot/firmware/intel-ucode.bin', 'Intel bare metal is detected.');
perfCheck($hw->hasModule('aesni') && $hw->hasModule('ccp') && !$hw->hasModule('qat') && !$hw->hasModule('amdtemp') && $hw->thermalRecommendation() === 'coretemp',
	'Modules are found in /boot/kernel and /boot/modules; the thermal recommendation follows the vendor.');
$vm = $detect(['hw.model' => 'Intel(R) Core(TM) i7', 'hw.machine' => 'amd64', 'kern.vm_guest' => 'vmware', 'hw.ncpu' => 1], [], $files);
perfCheck($vm->virtual && $vm->hwpstate === null && !$vm->hwpstateSupported() && $vm->microcodeFile === null && !$vm->hasPti() && !$vm->hasMds() && !$vm->rss
	&& $vm->epp === null, 'A virtual machine has no hardware performance states, microcode, PTI or MDS setting.');
$amd = $detect(['hw.model' => 'AMD Ryzen 5', 'hw.machine' => 'amd64', 'kern.vm_guest' => 'none', 'hw.ncpu' => 4, 'dev.cpufreq.0.freq_driver' => 'hwpstate0',
	'dev.hwpstate.0.epp' => 255], [], ['/boot/kernel/amdtemp.ko', '/boot/firmware/amd-ucode.bin']);
perfCheck($amd->vendor === 'amd' && $amd->hwpstate === 'amd' && $amd->epp === 100 && $amd->thermalRecommendation() === 'amdtemp'
	&& $amd->microcodeFile === '/boot/firmware/amd-ucode.bin', 'AMD CPPC is detected and its 0..255 preference is scaled to 0..100.');
$off = $detect(array_merge($intel, ['dev.cpufreq.0.freq_driver' => 'acpi_perf0']), ['hint.hwpstate_intel.0.disabled' => '1']);
perfCheck($off->hwpstate === null && $off->hwpstateDisabled && $off->hwpstateSupported(), 'Speed Shift switched off through the loader is still a supported choice.');
$arm = $detect(['hw.model' => 'ARM Cortex-A72', 'hw.machine' => 'arm64', 'kern.vm_guest' => 'none', 'hw.ncpu' => 4], [], []);
perfCheck($arm->vendor === null && $arm->microcodeFile === null && !$arm->hasModule('aesni') && CryptoPlan::choices($arm) === ['', 'none'],
	'arm64 offers Automatic and None only.');
perfCheck(PerformanceSettings::eppToAmd(100) === 255 && PerformanceSettings::eppToAmd(0) === 0
	&& PerformanceSettings::eppFromAmd(PerformanceSettings::eppToAmd(50)) === 50, 'The preference scale round-trips.');

// 2. The crypto plan.
perfCheck(CryptoPlan::choices($hw) === ['', 'aesni', 'aesni_cryptodev', 'ossl', 'ossl_cryptodev', 'ipsecmb', 'ipsecmb_cryptodev', 'cryptodev',
	'none'], 'Every module choice is offered when the modules exist.');
perfCheck(CryptoPlan::required('ossl_cryptodev') === ['ossl', 'cryptodev'] && CryptoPlan::required('none') === [] && CryptoPlan::required('') === [],
	'A choice names its modules.');
$base = PerformanceSettings::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>'));
$with = static function (array $override) use ($base): PerformanceSettings {
	$form = array_merge($base->toForm(), $override);
	return PerformanceSettings::fromSubmission($form);
};
perfCheck(CryptoPlan::modules($base, $hw) === ['ossl'] && CryptoPlan::modules($base, $detect($intel, [], ['/boot/kernel/aesni.ko'])) === ['aesni']
	&& CryptoPlan::modules($base, $detect($intel, [], [])) === [], 'Automatic is ossl, else aesni, else nothing.');
perfCheck(CryptoPlan::modules($with(['crypto_hardware' => 'aesni_cryptodev', 'crypto_ccp' => true, 'thermal_hardware' => 'auto']), $hw) === ['aesni',
	'cryptodev', 'ccp', 'coretemp'],
	'Offload flags and the automatic thermal module join the plan in a fixed order.');

// 3. Validation against the hardware: choices the machine cannot do are refused, inert values never are.
$base->validate($vm);
$base->validate($arm);
perfField(fn() => $with(['hwpstate' => false])->validate($vm), 'hwpstate');
$with(['hwpstate' => false])->validate($hw);
$with(['hwpstate' => false])->validate($off);
perfField(fn() => $with(['hwpstate_control_level' => '1'])->validate($amd), 'hwpstate_control_level');
$with(['hwpstate_control_level' => '1'])->validate($hw);
perfField(fn() => $with(['hwpstate_epp' => '30'])->validate($vm), 'hwpstate_epp');
$with(['hwpstate_epp' => '30'])->validate($amd);
$importedCpu = $with(['hwpstate' => false, 'hwpstate_control_level' => '1', 'hwpstate_epp' => '42']);
$importedCpu->validate($vm, $importedCpu);
perfCheck(PerformanceLoader::values($importedCpu, $vm) === [], 'Unavailable imported CPU controls produce no loader settings.');
perfField(fn() => $with(['hwpstate_epp' => '43'])->validate($vm, $importedCpu), 'hwpstate_epp');
perfField(fn() => $with(['crypto_hardware' => 'aesni'])->validate($arm), 'crypto_hardware');
perfField(fn() => $with(['crypto_qat' => true])->validate($hw), 'crypto_qat');
perfField(fn() => $with(['crypto_ccr' => true])->validate($hw), 'crypto_ccr');
$with(['crypto_ccp' => true])->validate($hw);
perfField(fn() => $with(['thermal_hardware' => 'amdtemp'])->validate($hw), 'thermal_hardware');
perfField(fn() => $with(['thermal_hardware' => 'auto'])->validate($arm), 'thermal_hardware');
$with(['thermal_hardware' => 'coretemp'])->validate($hw);
perfField(fn() => $with(['pti_disabled' => true])->validate($vm), 'pti_disabled');
$with(['pti_disabled' => true])->validate($hw);
perfField(fn() => $with(['mds_disable' => '2'])->validate($vm), 'mds_disable');
$with(['mds_disable' => '2'])->validate($hw);
perfField(fn() => $with(['nmbclusters' => '32767']), 'nmbclusters');
perfField(fn() => $with(['nmbclusters' => '16777217']), 'nmbclusters');
perfField(fn() => $with(['nmbclusters' => '12x']), 'nmbclusters');
perfCheck($with(['nmbclusters' => '32768'])->nmbclusters === 32768 && $with(['nmbclusters' => '16777216'])->nmbclusters === 16777216
	&& $with(['nmbclusters' => ''])->nmbclusters === null, 'The buffer range boundaries hold.');
perfField(fn() => $with(['hwpstate_epp' => '101']), 'hwpstate_epp');
perfField(fn() => $with(['powerd_ac_mode' => 'fast']), 'powerd_ac_mode');
perfField(fn() => $with(['mds_disable' => '7']), 'mds_disable');
perfField(fn() => $with(['crypto_hardware' => 'bogus']), 'crypto_hardware');
perfField(fn() => $with(['hwpstate_control_level' => '2']), 'hwpstate_control_level');

// 4. Loader values, the drop-in text, and the comparison with what the kernel booted with.
perfCheck(PerformanceLoader::values($base, $hw) === ['net.isr.maxthreads' => '-1', 'net.isr.bindthreads' => '1', 'cpu_microcode_load' => 'YES',
	'cpu_microcode_name' => '/boot/firmware/intel-ucode.bin'], 'The defaults ask for RSS threads and early microcode.');
perfCheck(PerformanceLoader::values($base, $vm) === [], 'A virtual machine without RSS asks for no loader value.');
$full = $with(['netisr_threads' => 'single', 'nmbclusters' => '262144', 'hwpstate' => false, 'hwpstate_control_level' => '0', 'pti_disabled' => true, 'microcode_early' => false]);
perfCheck(PerformanceLoader::values($full, $hw) === ['net.isr.maxthreads' => '1', 'kern.ipc.nmbclusters' => '262144', 'hint.hwpstate_intel.0.disabled' => '1',
	'machdep.hwpstate_pkg_ctrl' => '0', 'vm.pmap.pti' => '0'],
	'Every boot setting maps to its loader key; Intel gets only the Intel switch.');
perfCheck(array_keys(PerformanceLoader::values($full, $amd)) === ['net.isr.maxthreads', 'kern.ipc.nmbclusters', 'machdep.hwpstate_amd_cppc_enable', 'vm.pmap.pti'], 'AMD gets only the CPPC switch.');
$text = PerformanceLoader::render(PerformanceLoader::values($full, $hw));
perfCheck(str_starts_with($text, '# Managed by FreeSense') && str_contains($text, "kern.ipc.nmbclusters=\"262144\"\n") && str_ends_with($text, "vm.pmap.pti=\"0\"\n")
	&& PerformanceLoader::render([]) === '' && PerformanceLoader::FILE === '/boot/loader.conf.d/freesense-performance.conf',
		'The drop-in text is the FreeSense-owned file, never /boot/loader.conf.');
perfCheck(PerformanceLoader::changed(PerformanceLoader::values($base, $hw), PerformanceLoader::values($full, $hw)) === ['network', 'microcode',
	'speed_shift', 'pti'], 'Changed values name their reboot reasons.');
perfCheck(PerformanceLoader::changed(['vm.pmap.pti' => '0'], ['vm.pmap.pti' => '0']) === [], 'Equal values need no reboot.');
$booted = new FakeSystemFacts();
$booted->kenv = ['net.isr.maxthreads' => '-1', 'net.isr.bindthreads' => '1', 'cpu_microcode_load' => 'YES', 'cpu_microcode_name' => '/boot/firmware/intel-ucode.bin'];
perfCheck(PerformanceLoader::pending(PerformanceLoader::values($base, $hw), $booted) === [], 'A system booted with the wanted values has nothing pending.');
perfCheck(PerformanceLoader::pending(PerformanceLoader::values($full, $hw), $booted) === ['network', 'speed_shift', 'pti'],
	'Wanted values and values no longer wanted are pending until the next boot (microcode keys only count when wanted).');
perfCheck(PerformanceLoader::pending([], new FakeSystemFacts()) === [], 'Nothing is pending on a system with no loader values.');

$baseline = new FakeSystemFacts();
$baseline->kenv = ['net.isr.maxthreads' => '-1'];
perfCheck(PerformanceLoader::pending([], $baseline) === [], 'The shipped base thread default needs no reboot.');
$baseline->kenv = ['net.isr.maxthreads' => '1'];
perfCheck(PerformanceLoader::pending([], $baseline) === ['network']
	&& PerformanceLoader::pending(['net.isr.maxthreads' => '1'], $baseline) === [], 'A single-thread override clears only after booting the requested mode.');

// 5. Settings in the 1.2 format: read, minimal saves, inverted microcode flag, unrelated bytes.
$sectionBytes = static fn(DOMDocument $d, string $tag): string => $d->saveXML((new DOMXPath($d))->query('/freesense/' . $tag)->item(0));
$fixture = '<freesense format="2.0"><system><hostname>fw</hostname><netisr_threads>single</netisr_threads><nmbclusters>262144</nmbclusters>'
	. '<hwpstate>disabled</hwpstate><hwpstate_control_level>1</hwpstate_control_level><hwpstate_epp>25</hwpstate_epp><powerd_enable></powerd_enable>'
	. '<powerd_ac_mode>max</powerd_ac_mode><powerd_normal_mode>bogus</powerd_normal_mode><crypto_hardware>ossl_cryptodev</crypto_hardware><crypto_ccp/>'
	. '<thermal_hardware>coretemp</thermal_hardware><microcode_early_disable/><pti_disabled/><mds_disable>1</mds_disable><future>keep</future></system>'
	. '<interfaces><lan><enable/><if>em0</if></lan></interfaces><filter><rule><descr>a &amp; b</descr></rule></filter><other><x>1</x></other></freesense>';
$doc = ConfigurationDocument::parse($fixture);
$current = PerformanceSettings::fromDocument($doc);
perfCheck($current->netisrSingle && $current->nmbclusters === 262144 && !$current->hwpstate && $current->hwpstateControlLevel === '1' && $current->hwpstateEpp === 25
	&& $current->flag('powerd_enable') && $current->powerdAc === 'max' && $current->powerdBattery === 'hadp' && $current->powerdNormal === 'hadp'
	&& $current->cryptoHardware === 'ossl_cryptodev' && $current->flag('crypto_ccp') && !$current->flag('crypto_qat') && $current->thermalHardware === 'coretemp'
	&& !$current->microcodeEarly && $current->flag('pti_disabled') && $current->mdsDisable === '1',
		'A 1.2 file reads, with the inverted microcode flag and defaults for invalid values.');
$untouched = [];
foreach (['interfaces', 'filter', 'other'] as $tag) {
	$untouched[$tag] = $sectionBytes($doc, $tag);
}
$before = $doc->saveXML();
$current->applyTo($doc);
perfCheck($doc->saveXML() === $before, 'Saving unchanged settings leaves the whole file byte for byte (even an invalid stored mode).');
$back = $current->toForm();
$back['netisr_threads'] = 'auto';
$back['nmbclusters'] = '';
$back['hwpstate'] = true;
$back['hwpstate_control_level'] = '0';
$back['microcode_early'] = true;
$back['pti_disabled'] = false;
$back['mds_disable'] = '';
$back['powerd_ac_mode'] = 'min';
PerformanceSettings::fromSubmission($back)->applyTo($doc);
$xml = $doc->saveXML();
perfCheck(!str_contains($xml, 'netisr_threads') && !str_contains($xml, '<nmbclusters') && str_contains($xml, '<hwpstate>enabled</hwpstate>')
	&& str_contains($xml, '<hwpstate_control_level>0</hwpstate_control_level>') && !str_contains($xml, 'microcode_early_disable')
	&& !str_contains($xml, 'pti_disabled') && !str_contains($xml, 'mds_disable') && str_contains($xml, '<powerd_ac_mode>min</powerd_ac_mode>')
	&& str_contains($xml, '<powerd_normal_mode>bogus</powerd_normal_mode>') && str_contains($xml, '<future>keep</future>') && str_contains($xml, '<crypto_ccp/>')
	&& str_contains($xml, '<hwpstate_epp>25</hwpstate_epp>'), 'Only the changed elements change; an untouched invalid value stays in the file.');
foreach ($untouched as $tag => $bytes) {
	perfCheck($sectionBytes(ConfigurationDocument::parse($xml), $tag) === $bytes, "Section $tag must be byte for byte unchanged.");
}
$bare = ConfigurationDocument::parse('<freesense format="2.0"><other>keep</other></freesense>');
$with(['microcode_early' => false, 'crypto_qat' => true])->applyTo($bare);
perfCheck(str_contains($bare->saveXML(), '<system><crypto_qat/><microcode_early_disable/></system>')
	|| str_contains($bare->saveXML(), '<microcode_early_disable/>'), 'The system section is created when a setting is saved.');
perfCheck($base->revision() !== $current->revision() && $current
	->revision() === PerformanceSettings::fromDocument(ConfigurationDocument::parse($fixture))->revision(), 'The revision follows the content.');
try {
	new PerformanceSettings(false, null, true, '', null, ['powerd_enable' => true], 'hadp', 'hadp', 'hadp', '', '', true, '');
	throw new RuntimeException('Incomplete switches must be refused.');
} catch (InvalidField) {
}

// 6. The applier: drop-ins, modules, sysctl, powerd; failures put the drop-ins back; the boot replay.
$dir = sys_get_temp_dir() . '/fs20-performance-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$host = new SysctlFakeHost();
	$host->oids['hw.mds_disable'] = ['value' => '3', 'writable' => true];
	foreach ([0, 1] as $cpu) {
		$host->oids["dev.hwpstate_intel.$cpu.epp"] = ['value' => '50', 'writable' => true];
	}
	$loaded = [];
	$calls = [];
	$failLoad = [];
	$serviceExit = 0;
	$command = static function (array $argv) use ($host, &$loaded, &$calls, &$failLoad, &$serviceExit): CommandOutput {
		if ($argv[0] === '/sbin/kldstat') {
			$registered = $argv[2] === '-m' && $argv[3] !== 'ossl';
			return new CommandOutput(($registered || $argv[2] === '-n') && in_array($argv[3], $loaded, true) ? 0 : 1, '');
		}
		if ($argv[0] === '/sbin/kldload') {
			$calls[] = $argv;
			if (in_array($argv[1], $failLoad, true)) {
				return new CommandOutput(1, '');
			}
			$loaded[] = $argv[1];
			return new CommandOutput(0, '');
		}
		if ($argv[0] === '/usr/sbin/service') {
			$calls[] = $argv;
			return new CommandOutput($serviceExit, '');
		}
		return $host($argv);
	};
	$loaderFile = new NicBootFile($dir . '/loader.conf.d/freesense-performance.conf');
	$powerdFile = new NicBootFile($dir . '/rc.conf.d/powerd');
	$facts = new FakeSystemFacts();
	$facts->kenv = $booted->kenv;
	$applier = new PerformanceApplier($loaderFile, $powerdFile, new SysctlApplier(new SysctlKernel($command(...))), new KernelModules($command(...)), $facts, $command(...));
	$want = $with(['crypto_hardware' => 'ossl_cryptodev', 'crypto_ccp' => true, 'thermal_hardware' => 'auto', 'powerd_enable' => true, 'powerd_ac_mode' => 'adp',
		'hwpstate_epp' => '30', 'mds_disable' => '2', 'nmbclusters' => '262144']);
	$result = $applier->apply($want, $base, $hw);
	perfCheck($loaded === ['ossl', 'cryptodev', 'ccp', 'coretemp'], 'The planned modules load in order: ' . implode(',', $loaded));
	perfCheck($host->oids['hw.mds_disable']['value'] === '2' && $host->oids['dev.hwpstate_intel.0.epp']['value'] === '30' && $host->oids['dev.hwpstate_intel.1.epp']['value'] === '30',
		'The MDS mode and the preference of every CPU are set and read back.');
	perfCheck(in_array(['/usr/sbin/service', 'powerd', 'onerestart'], $calls, true), 'PowerD is restarted through the service door.');
	perfCheck($loaderFile->read() === PerformanceLoader::render(PerformanceLoader::values($want, $hw))
		&& str_contains((string)$loaderFile->read(), 'kern.ipc.nmbclusters="262144"'), 'The loader drop-in is written.');
	perfCheck(str_contains((string)$powerdFile->read(), 'powerd_enable="YES"')
		&& str_contains((string)$powerdFile->read(), 'powerd_flags="-a adp -b hadp -n hadp"'), 'The powerd drop-in carries the modes.');
	perfCheck(array_diff($result['rebootRequired'], ['network']) === [] && in_array('network', $result['rebootRequired'], true) && count($result['applied']) >= 6,
		'Only the buffer change needs a reboot: ' . implode(',', $result['rebootRequired']));
	// Dropping a loaded module cannot be undone while running.
	$result = $applier->apply($with(['crypto_hardware' => 'none']), $want, $hw);
	perfCheck(in_array('crypto', $result['rebootRequired'], true) && in_array('thermal', $result['rebootRequired'], true) && $powerdFile->read() === null,
		'Unloading modules needs a reboot and switching PowerD off removes its drop-in.');
	// A module the kernel refuses: the drop-ins are put back and the save fails.
	$loaderBefore = $loaderFile->read();
	$failLoad = ['aesni'];
	try {
		$applier->apply($with(['crypto_hardware' => 'aesni', 'nmbclusters' => '300000']), $base, $hw);
		throw new RuntimeException('A refused module must fail the save.');
	} catch (RuntimeException $failure) {
		perfCheck(str_contains($failure->getMessage(), 'aesni') && $loaderFile->read() === $loaderBefore, 'A failed step restores the loader drop-in.');
	}
	$failLoad = [];
	// A kernel that keeps no MDS value fails the save too.
	$host->ignoreWrites = ['hw.mds_disable'];
	try {
		$applier->apply($with(['mds_disable' => '1']), $base, $hw);
		throw new RuntimeException('An unconfirmed value must fail the save.');
	} catch (RuntimeException $failure) {
		perfCheck(str_contains($failure->getMessage(), 'hw.mds_disable') && $loaderFile->read() === $loaderBefore, 'An unconfirmed run-time value fails and restores the drop-in.');
	}
	$host->ignoreWrites = [];
	// PowerD that does not start fails the save.
	$serviceExit = 1;
	try {
		$applier->apply($with(['powerd_enable' => true]), $base, $hw);
		throw new RuntimeException('PowerD that does not start must fail the save.');
	} catch (RuntimeException) {
		perfCheck($powerdFile->read() === null, 'The powerd drop-in is put back when PowerD does not start.');
	}
	$serviceExit = 0;
	// Boot replay: drop-ins are rewritten to match, modules loaded, values set; failures are reported, never thrown.
	unlink($loaderFile->path());
	$loaded = [];
	$host->oids['hw.mds_disable']['value'] = '3';
	$boot = $applier->boot($want, $hw);
	perfCheck($loaderFile->read() === PerformanceLoader::render(PerformanceLoader::values($want, $hw)) && $powerdFile->read() === PerformanceApplier::powerdText($want)
		&& $loaded === ['ossl', 'cryptodev', 'ccp', 'coretemp'] && $host->oids['hw.mds_disable']['value'] === '2' && $boot['failures'] === [], 'Boot replays the saved settings.');
	$failLoad = ['ccp'];
	$loaded = [];
	$boot = $applier->boot($want, $hw);
	perfCheck(count($boot['failures']) === 1 && str_contains($boot['failures'][0], 'ccp') && in_array('coretemp', $loaded, true),
		'A module that fails at boot is reported and the rest still loads.');
	$blind = new PerformanceApplier($loaderFile, $powerdFile, new SysctlApplier(new SysctlKernel(static fn(array $a) => throw new RuntimeException('none'))),
		new KernelModules(static fn(array $a) => throw new RuntimeException('none')), $facts, static fn(array $a) => throw new RuntimeException('none'));
	perfCheck(count($blind->boot($want, $hw)['failures']) >= 1, 'A system without the tools reports failures instead of stopping the boot.');
	try {
		(new KernelModules($command(...)))->load('evil');
		throw new RuntimeException('A module outside the allow list must be refused.');
	} catch (RuntimeException $failure) {
		perfCheck(str_contains($failure->getMessage(), 'not managed'), 'Only allow-listed modules are loaded.');
	}
	perfCheck(array_all($calls, static fn(array $argv): bool => $argv[0] !== '/sbin/kldload' || in_array($argv[1], HardwareDetector::MODULES, true)),
		'Every kldload used an allow-listed module.');

	$failLoad = [];
	// 7. The form and the reader.
	$schema = PerformanceForm::Save->schema();
	perfCheck($schema['maxRequestBytes'] === FormInput::limits($schema)[0] && PerformanceForm::Save->permission() === ApiPermission::EditAdvancedPerformance
		&& PerformanceForm::Save->path() === '/api/v1/system/advanced/performance' && array_keys($schema['fields'])[0] === 'revision'
		&& count($schema['fields']) === 1 + count(PerformanceForm::LABELS), 'The command is registered under its page with every field.');
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save($fixture);
	$detector = new HardwareDetector((static function () use ($intel) { $f = new FakeSystemFacts($intel); return $f; })(), $exists);
	$submit = static function (array $input, ?Closure $authorize = null) use ($store, $detector, $applier): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], PerformanceForm::Save->schema(), json_encode($input, JSON_THROW_ON_ERROR));
		return PerformanceForm::Save->execute($store, $values, $authorize ?? static fn() => null, $applier, $detector);
	};
	$body = static fn(array $over = []): array => $over + ['revision' => PerformanceSettings::fromDocument($store->document())->revision()]
		+ PerformanceSettings::fromDocument($store->document())->toForm();
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			perfCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$stored = $store->read();
	$reject(fn() => $submit($body(['nmbclusters' => '100'])), 422, 'nmbclusters');
	$reject(fn() => $submit($body(['crypto_qat' => true])), 422, 'crypto_qat');
	$reject(fn() => $submit($body(['thermal_hardware' => 'amdtemp'])), 422, 'thermal_hardware');
	$reject(fn() => $submit($body(['crypto_hardware' => 'x'])), 422, 'crypto_hardware');
	$reject(fn() => $submit($body(['extra' => 1])), 422);
	$reject(fn() => $submit($body(['revision' => str_repeat('3', 64)])), 409);
	$reject(fn() => $submit($body(), static fn() => throw new FormError(403, 'forbidden', 'Access withdrawn.')), 403);
	perfCheck($store->read() === $stored, 'A refusal writes nothing.');
	$host->ignoreWrites = ['hw.mds_disable'];
	$reject(fn() => $submit($body(['mds_disable' => '0'])), 503);
	$host->ignoreWrites = [];
	perfCheck($store->read() === $stored, 'An unconfirmed run-time value keeps the previous configuration.');
	$receipt = $submit($body(['nmbclusters' => '300000', 'powerd_ac_mode' => 'min', 'pti_disabled' => false]));
	$saved = $store->document();
	$now = PerformanceSettings::fromDocument($saved);
	perfCheck($now->nmbclusters === 300000 && $now->powerdAc === 'min' && !$now->flag('pti_disabled') && $receipt['revision'] === $now->revision()
		&& in_array('network', $receipt['rebootRequired'], true) && in_array('pti', $receipt['rebootRequired'], true), 'A save commits the settings and names what needs a reboot.');
	foreach ($untouched as $tag => $bytes) {
		perfCheck($sectionBytes($saved, $tag) === $bytes, "Section $tag stays byte for byte after the page saves.");
	}
	perfCheck(str_contains($store->read(), '<future>keep</future>'), 'Unknown elements stay.');
	$page = new PerformancePage($facts, $detector);
	$data = $page->read($store, $store->document(), PerformanceForm::PATH)->packet()['body']['data'];
	perfCheck($data['nmbclusters'] === '300000' && $data['hardware']['hwpstate'] === 'intel' && $data['offered']['crypto_qat'] === false && $data['offered']['crypto_ccp'] === true
		&& $data['offered']['pti_disabled'] === true && $data['offered']['mds_disable'] === true && $data['offered']['hwpstate_control_level'] === true
		&& in_array('coretemp', $data['offered']['thermal_hardware'], true) && !in_array('amdtemp', $data['offered']['thermal_hardware'], true)
		&& in_array('auto', $data['offered']['thermal_hardware'], true) && is_array($data['pendingReboot']) && $data['pendingReboot'] !== []
		&& $data['revision'] === PerformanceSettings::fromDocument($store->document())->revision(), 'The reader reports the values, the offered choices and the pending reboot.');
	$vmPage = new PerformancePage(new FakeSystemFacts(['hw.model' => 'QEMU', 'hw.machine' => 'amd64', 'kern.vm_guest' => 'kvm', 'hw.ncpu' => 1]),
		new HardwareDetector(new FakeSystemFacts(['hw.model' => 'QEMU', 'hw.machine' => 'amd64', 'kern.vm_guest' => 'kvm', 'hw.ncpu' => 1]),
		static fn(string $p): bool => false));
	$vmData = $vmPage->read($store, $store->document(), PerformanceForm::PATH)->packet()['body']['data'];
	perfCheck($vmData['offered']['hwpstate'] === false && $vmData['offered']['pti_disabled'] === false && $vmData['offered']['mds_disable'] === false
		&& $vmData['offered']['microcode_early'] === false
		&& $vmData['offered']['crypto_hardware'] === ['', 'none'] && $vmData['offered']['thermal_hardware'] === [''], 'A virtual machine is offered nothing it cannot do.');

	// A 1.2 Intel backup on a VM retains its CPU preferences when saving an unrelated field.
	$cpuXml = '<hwpstate>disabled</hwpstate><hwpstate_control_level>0</hwpstate_control_level><hwpstate_epp>42</hwpstate_epp>';
	$factory = file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml');
	$store->save(ConfigurationImporter12::import(str_replace('</system>', $cpuXml . '</system>', $factory))['xml']);
	$rules = $sectionBytes($store->document(), 'firewall');
	$vmDetector = new HardwareDetector(new FakeSystemFacts(['kern.vm_guest' => 'kvm']), static fn(string $path): bool => false);
	PerformanceForm::Save->execute($store, $body(['nmbclusters' => '300000']), static fn() => null, $applier, $vmDetector);
	perfCheck(str_contains($store->read(), $cpuXml) && $sectionBytes($store->document(), 'firewall') === $rules
		&& $loaderFile->read() === PerformanceLoader::render(['kern.ipc.nmbclusters' => '300000']), 'Imported CPU choices stay stored and inactive on the VM.');

	// 8. Grants.
	$grant = 'page-system-advanced-performance';
	perfCheck(ApiPermission::AdvancedPerformance->permits([$grant], []) && ApiPermission::EditAdvancedPerformance->permits([$grant], [])
		&& !ApiPermission::EditAdvancedPerformance->permits([$grant], [], true) && !ApiPermission::EditAdvancedPerformance->permits([$grant, 'user-config-readonly'], [])
		&& !ApiPermission::AdvancedPerformance->permits(['page-system-advanced-sysctl'], []) && ApiPermission::AdvancedPerformance->permits([$grant], ['system.settings:read'])
		&& !ApiPermission::EditAdvancedPerformance->permits([$grant], ['system.settings:read']), 'The pinned grant, scope and read-only rules govern the page.');
	perfCheck(isset(ManagementRouter::systemCommands()['saveAdvancedPerformance']), 'The command is registered with the router.');
} finally {
	foreach (['loader.conf.d', 'rc.conf.d'] as $sub) {
		array_map('unlink', glob($dir . '/' . $sub . '/*') ?: []);
		is_dir($dir . '/' . $sub) && rmdir($dir . '/' . $sub);
	}
	array_map('unlink', array_filter(glob($dir . '/{,.}*', GLOB_BRACE) ?: [], 'is_file'));
	rmdir($dir);
}
echo "Performance settings checks passed.\n";
