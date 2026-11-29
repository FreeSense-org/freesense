<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* The firewall passes CARP before a VHID exists: only the pass is added to the confirmed generation, otherwise refuse. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Http\Firewall\VirtualIpForm;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

$dir = sys_get_temp_dir() . '/freesense-carp-admission-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$config = new ConfigurationStore($dir);
	$config->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.2</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$kernel = new TestPacketFilter();
	$journal = new ActivationJournal($dir);
	$service = new PolicyActivation($config, $journal, $kernel);
	$admit = static fn() => $config->withLockedDocument($service->admitCarp(...));
	$digest = static fn(): string => hash('sha256', SavedCandidate::fromDocument($config->document())->text);
	$confirmed = static fn(): SavedCandidate => $journal->read()['current']['candidate'];

	rejectActivation($admit, ActivationConflict::class);
	$service->apply($digest());
	verifyActivation(!str_contains($confirmed()->text, 'fs:carp'), 'A generation without CARP already passes it.');

	// The operator saved a rule (not applied) and the CARP address.
	$rules = new StoredPolicy($config);
	$rules->replace($rules->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.77', 'destination' => 'any']]);
	$config->update(static fn(string $xml): string => str_replace('</freesense>', '<virtualip><vip><mode>carp</mode><interface>lan</interface><vhid>7</vhid>'
		. '<advskew>0</advskew><advbase>1</advbase><password>fixture</password><uniqid>5f0000000000a</uniqid><subnet_bits>24</subnet_bits>'
		. '<subnet>192.0.2.1</subnet></vip></virtualip></freesense>', $xml));

	// A foreign ruleset and an interrupted operation refuse.
	$own = $kernel->native;
	$kernel->native = $kernel->nativeForText("foreign\n");
	rejectActivation($admit, ActivationConflict::class);
	$kernel->native = $own;
	$kernel->fault = 'before';
	rejectActivation($admit, Error::class);
	$kernel->fault = '';
	rejectActivation($admit, ActivationConflict::class);
	$service->recover();

	$state = $journal->read();
	verifyActivation(str_contains($state['current']['candidate']->text, 'quick proto carp all no state label "fs:carp"')
		&& str_contains($state['current']['candidate']->text, 'quick proto carp from (self)'), 'The CARP pass is not confirmed.');
	verifyActivation(!str_contains($state['current']['candidate']->text, '192.0.2.77'), 'An unapplied rule edit became active.');
	verifyActivation($service->status()['active_sha256'] === $state['current']['sha256'], 'The admitted generation is not the loaded one.');
	$loads = $kernel->loads;
	$admit();
	verifyActivation($kernel->loads === $loads, 'A generation that already passes CARP was loaded again.');

	// Rolling the firewall back keeps the pass while the current generation has it.
	$service->apply($digest());
	$service->rollback($journal->read()['current']['sha256']);
	verifyActivation($confirmed()->permitsCarp(), 'A rollback dropped the CARP pass.');

	// A CARP address removed from the saved draft stays live until the virtual IPs are applied: the firewall keeps the pass.
	$vhid = true;
	$live = new PolicyActivation($config, $journal, $kernel, vhidLive: static function () use (&$vhid): bool { return $vhid; });
	$saved = $config->document()->saveXML();
	$config->update(static fn(string $xml): string => preg_replace('#<virtualip>.*</virtualip>#s', '', $xml));
	$checked = static function () use ($config, &$vhid): string {
		return hash('sha256', SavedCandidate::fromDocument($config->document(), vhidLive: static fn(): bool => $vhid)->text);
	};
	$live->apply($checked());
	verifyActivation($confirmed()->permitsCarp(), 'The pass was dropped while a VHID is configured.');
	verifyActivation($live->status()['configured_sha256'] === $live->status()['active_sha256'], 'The kept pass shows as an unapplied change.');
	$vhid = false;
	$live->apply($checked());
	verifyActivation(!$confirmed()->permitsCarp(), 'Without a VHID and without a CARP address the pass stays.');

	// Cold filter at boot: a confirmed generation without the pass is loaded with it.
	unlink($dir . '/firewall-generations.json');
	$kernel->reset();
	$config->update(static fn(string $xml): string => preg_replace('#<virtualip>.*</virtualip>#s', '', $xml));
	$journal = new ActivationJournal($dir);
	$service = new PolicyActivation($config, $journal, $kernel);
	$service->apply($digest());
	$kernel->reset();
	$config->withLockedDocument($service->admitCarp(...));
	verifyActivation($kernel->native['enabled'] && $journal->read()['current']['candidate']->permitsCarp(), 'Boot did not load the CARP pass.');

	// The running system is asked through ifconfig.
	$ifconfig = static fn(string $out): CarpStatus => new CarpStatus(static fn(array $argv): CommandOutput => new CommandOutput(0, $out));
	verifyActivation($ifconfig("em0: flags=8843\n\tcarp: BACKUP vhid 7 advbase 1 advskew 100\n")->configured()
		&& !$ifconfig("em0: flags=8843\n\tinet 192.0.2.2\n")->configured(), 'The configured VHIDs were not read.');

	// What the page tells the operator.
	$notices = VirtualIpForm::notices(false, ['addresses' => [['advskew' => 0]], 'devices' => 'VLAN 5 failed.', 'proxyArp' => ['missing' => true]]);
	verifyActivation(count($notices) === 5 && str_contains(implode(' ', $notices), 'passes the CARP') && str_contains(implode(' ', $notices), 'VLAN 5 failed.')
		&& str_contains(implode(' ', $notices), 'choparp'), 'Apply notices: ' . json_encode($notices));
	echo "CARP admission tests passed.\n";
} finally {
	foreach (glob($dir . '/*') as $file) unlink($file);
	rmdir($dir);
}
