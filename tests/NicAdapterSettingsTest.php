<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Network\Nic\{AdapterCapabilities, AdapterSettings, AdapterSettingsValidator, DetectedTuning, NicFieldError, OffloadSetting, TuningValidator};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}

$validator = new AdapterSettingsValidator(new TuningValidator(4));
$full = AdapterCapabilities::fromReported(['txcsum' => true, 'tso4' => true, 'lro' => true, 'vlanhwtag' => true, 'wolmagic' => true, 'ipsec' => true, 'jumbomtu' => true]);
$bare = new AdapterCapabilities([]);
$det = DetectedTuning::fromArray(['driver' => 'ix', 'found' => true, 'iflib' => true, 'controls' => ['fc' => '3', 'queues' => '0', 'rxds' => '1024']]);
$codes = static fn($r): array => array_map(static fn(NicFieldError $e): string => $e->field . ':' . $e->code, $r->errors);

foreach (OffloadSetting::cases() as $s) {
	verify($full->supports($s) && !$bare->supports($s) && $s->label() !== '', "support {$s->value}");
}
foreach (['rxcsum', 'txcsum6', 'rxcsum6'] as $c) {
	verify((new AdapterCapabilities([$c]))->supports(OffloadSetting::Checksum), "checksum via $c");
}
foreach (['tso4', 'tso6'] as $c) {
	verify((new AdapterCapabilities([$c]))->supports(OffloadSetting::Tso), "tso via $c");
}
verify(!(new AdapterCapabilities(['tso4']))->supports(OffloadSetting::Lro) && !(new AdapterCapabilities(['jumbomtu']))->supports(OffloadSetting::Checksum), 'no cross support');
verify(AdapterCapabilities::fromReported(['lro', 'jumbomtu'])->jumbo(), 'list form');
$threw = false;
try {
	new AdapterCapabilities([1]);
} catch (InvalidArgumentException) {
	$threw = true;
}
verify($threw, 'bad capability name');

$ok = $validator->validate(['settings' => ['tso' => 'off', 'lro' => 'on'], 'mtu' => ' 9000 ', 'tuning' => ['fc' => '0', 'queues' => '', 'rxds' => 2048]], $full, $det);
verify($ok->valid() && $ok->settings->mtu === 9000 && $ok->settings->offloads['tso'] === 'off' && $ok->settings->offloads['checksum'] === 'inherit', 'normalized record');
verify($ok->settings->tuning === ['fc' => '0', 'rxds' => '2048'], 'empty tuning dropped, ints normalised');
$empty = $validator->validate([], $bare, $det);
verify($empty->valid() && $empty->settings == AdapterSettings::defaults(), 'empty input is defaults');

$bad = $validator->validate(['settings' => ['tso' => 'on', 'vlan' => 'inherit', 'lro' => 'maybe']], $bare, $det);
verify($codes($bad) === ['settings.tso:offload_unsupported', 'settings.lro:offload_value'], 'unsupported and bad value');
verify(!$bad->valid() && $bad->settings === null, 'invalid has no record');
verify($validator->validate(['settings' => ['vlan' => 'inherit', 'tso' => 'inherit']], $bare, $det)->valid(), 'unsupported accepts only inherit');
verify($codes($validator->validate(['settings' => ['bogus' => 'on']], $full, $det)) === ['settings.bogus:unknown_setting'], 'unknown offload key');
verify($codes($validator->validate(['settings' => 'on'], $full, $det)) === ['settings:type'], 'settings type');
verify($codes($validator->validate(['settings' => ['tso' => true]], $full, $det)) === ['settings.tso:offload_value'], 'bool offload');
verify($codes($validator->validate(['extra' => 1], $full, $det)) === ['extra:unknown_field'], 'unknown top key');

$cases = [['575', false, 'mtu_range'], ['576', true, null], ['1500', true, null], ['1501', false, 'mtu_jumbo'], ['16384', false, 'mtu_jumbo'],
	['16385', false, 'mtu_range'], ['abc', false, 'mtu_range'], ['-1', false, 'mtu_range'], ['15.5', false, 'mtu_range'], ['', true, null], ['0', false, 'mtu_range']];
foreach ($cases as [$mtu, $okBare, $code]) {
	$r = $validator->validate(['mtu' => $mtu], $bare, $det);
	verify($r->valid() === $okBare && ($code === null || $codes($r) === ["mtu:$code"]), "mtu '$mtu' without jumbo");
}
foreach (['576', '1500', '1501', '9000', '16384'] as $mtu) {
	verify($validator->validate(['mtu' => $mtu], $full, $det)->valid(), "mtu $mtu with jumbo");
}
verify($codes($validator->validate(['mtu' => '16385'], $full, $det)) === ['mtu:mtu_range']
	&& $codes($validator->validate(['mtu' => '575'], $full, $det)) === ['mtu:mtu_range'], 'bounds with jumbo');
verify($validator->validate(['mtu' => 1400], $bare, $det)->settings->mtu === 1400, 'int mtu');
verify($codes($validator->validate(['mtu' => 1400.0], $bare, $det)) === ['mtu:type'] && $codes($validator->validate(['mtu' => ['1']], $bare, $det)) === ['mtu:type'], 'mtu types');

verify($codes($validator->validate(['tuning' => ['bogus' => '1']], $full, $det)) === ['tuning.bogus:unknown_tuning'], 'unknown tuning');
verify($codes($validator->validate(['tuning' => ['fc' => '9']], $full, $det)) === ['tuning.fc:tuning_choice'], 'tuning choice');
verify($codes($validator->validate(['tuning' => ['txds' => '128']], $full, $det)) === ['tuning.txds:tuning_unavailable'], 'tuning not on adapter');
verify($codes($validator->validate(['tuning' => ['queues' => '5']], $full, $det)) === ['tuning.queues:tuning_count'], 'queues over cpus');
verify($codes($validator->validate(['tuning' => ['fc' => ['0']]], $full, $det)) === ['tuning.fc:type'], 'tuning value type');
verify($codes($validator->validate(['tuning' => 'x'], $full, $det)) === ['tuning:type'], 'tuning container type');
verify(count($validator->validate(['mtu' => 'x', 'tuning' => ['fc' => '9'], 'settings' => ['tso' => 'on']], $bare, $det)->errors) === 3, 'all errors reported');

$old = AdapterSettings::fromStored(['tuning' => ['fc' => '0', 'queues' => '2']]);
$same = new AdapterSettings(AdapterSettings::defaults()->offloads, 1400, ['fc' => '1', 'queues' => '2']);
verify(!$same->rebootNeededFrom($old), 'live and mtu change need no reboot');
verify((new AdapterSettings([], null, ['fc' => '0']))->rebootNeededFrom($old), 'queues removed');
verify((new AdapterSettings([], null, ['fc' => '0', 'queues' => '4']))->rebootNeededFrom($old), 'queues changed');
verify((new AdapterSettings([], null, ['fc' => '0', 'queues' => '2', 'rxds' => '512']))->rebootNeededFrom($old), 'descriptors added');
verify((new AdapterSettings([], null, ['txds' => '512']))->rebootNeededFrom(AdapterSettings::defaults()), 'txds added');
verify(!AdapterSettings::defaults()->rebootNeededFrom(AdapterSettings::defaults()) && !$old->rebootNeededFrom($old), 'unchanged');

echo "NicAdapterSettingsTest passed ($checks checks)\n";
