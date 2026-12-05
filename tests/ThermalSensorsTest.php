<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Thermal sensors and the CPU security rows of the System widget.
use FreeSense\System\Hardware\CpuSecurity;
use FreeSense\System\Hardware\ThermalSensors;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';

function thermal(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }

thermal(ThermalSensors::celsius(3231) === 50.0 && ThermalSensors::celsius('3231') === 50.0 && ThermalSensors::celsius('52.5C') === 52.5
	&& ThermalSensors::celsius('-3C') === -3.0, 'Readings convert to Celsius.');
foreach ([0, 12, 99999, 'hot', '', [1]] as $bad) {
	thermal(ThermalSensors::celsius($bad) === null, 'An implausible reading is dropped: ' . json_encode($bad));
}
$facts = new FakeSystemFacts(['dev.cpu.1.temperature' => 3281, 'dev.cpu.0.temperature' => 3231, 'dev.cpu.0.freq' => 2400, 'dev.cpu.10.temperature' => 3301,
	'hw.acpi.thermal.tz0.temperature' => '27.9C', 'dev.pchtherm.0.temperature' => 3200, 'dev.cpu.2.temperature' => 5]);
$sensors = (new ThermalSensors($facts))->read();
thermal(array_column($sensors, 'id') === ['core0', 'core1', 'core10', 'pch0', 'zone0'], 'Sensors sort by kind and number: ' . json_encode(array_column($sensors, 'id')));
thermal($sensors[0]['celsius'] === 50.0 && $sensors[4]['label'] === 'Thermal zone 0' && (new ThermalSensors($facts))->hottest() === 57.0, 'Values and the hottest sensor.');
thermal((new ThermalSensors(new FakeSystemFacts()))->read() === [] && (new ThermalSensors(new FakeSystemFacts()))->hottest() === null, 'A machine without sensors has none.');

$run = static fn(string $out, int $code = 0): Closure => static fn(array $argv): CommandOutput => new CommandOutput($code, $argv === ['/usr/sbin/cpucontrol', '-m', '0x8b', '/dev/cpuctl0'] ? $out : '');
$none = static fn(string $module): ?bool => $module === 'aesni' || $module === 'ossl';
$intel = new CpuSecurity(new FakeSystemFacts(['hw.model' => 'Intel(R) Xeon', 'vm.pmap.pti' => 1, 'hw.mds_disable_state' => 'VERW']), $run("MSR 0x8b: 0x000000f6 0x00000000\n"), $none);
thermal($intel->read() === ['microcode' => '0xf6', 'pti' => 'enabled', 'mds' => 'VERW', 'crypto' => ['aesni', 'ossl']], 'Intel rows: ' . json_encode($intel->read()));
$amd = new CpuSecurity(new FakeSystemFacts(['hw.model' => 'AMD EPYC', 'vm.pmap.pti' => 0]), $run("MSR 0x8b: 0x00000000 0x0a201016\n"), static fn(): ?bool => false);
thermal($amd->read() === ['microcode' => '0xa201016', 'pti' => 'disabled', 'mds' => null, 'crypto' => []], 'AMD rows: ' . json_encode($amd->read()));
$missing = new CpuSecurity(new FakeSystemFacts(), $run('', 1), static fn(): ?bool => null);
thermal($missing->read() === ['microcode' => null, 'pti' => null, 'mds' => null, 'crypto' => []], 'Nothing available.');
$throws = new CpuSecurity(new FakeSystemFacts(), static function (): CommandOutput { throw new RuntimeException('no'); }, static function (): ?bool { throw new RuntimeException('no'); });
thermal($throws->read()['microcode'] === null && $throws->read()['crypto'] === [], 'A failing command is not an error.');
echo "thermal ok\n";
