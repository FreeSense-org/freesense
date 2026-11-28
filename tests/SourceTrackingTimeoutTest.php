<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\FsFilterFingerprint;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

$dir = sys_get_temp_dir().'/freesense-source-timeout-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$config = new ConfigurationStore($dir);
	$config->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces></freesense>');
	$candidate = static fn(): SavedCandidate => SavedCandidate::fromDocument($config->document());
	$initial = $candidate();
	$initialHash = hash('sha256',$initial->text);
	verifyActivation(!isset($initial->input()['source_tracking_timeout']) && !str_contains($initial->text,'set timeout'), 'Historical compiler bytes changed.');
	$settings = static fn(): array => GatewayLoadBalancing::draft($config->document());
	$save = static fn(bool $enabled, ?int $seconds): array => $config->editDocument(
		static fn(DOMDocument $doc): array => GatewayLoadBalancing::save($doc,GatewayLoadBalancing::draft($doc)['revision'],$enabled,$seconds));
	$default = $settings();
	verifyActivation($default['revision'] === hash('sha256',"freesense-gateway-sticky-v1\n0"), 'Default settings revision changed.');
	foreach (['-1',' 2','01','3.0','1e2','2147483648','99999999999'] as $invalid) {
		rejectActivation(fn()=>GatewayLoadBalancing::parseTimeout($invalid),InvalidField::class);
	}
	verifyActivation(GatewayLoadBalancing::parseTimeout('2147483647') === GatewayLoadBalancing::MAX_SOURCE_TRACKING_TIMEOUT,'Kernel timeout limit lost.');
	rejectActivation(fn()=>$save(false,3),InvalidField::class);
	foreach ([null,false,'20',0,-1,2147483648] as $invalid) {
		rejectActivation(fn()=>SavedCandidate::fromInput($initial->ruleRevision,$initial->natRevision,
			$initial->input()+['source_tracking_timeout'=>$invalid]),InvalidArgumentException::class);
	}
	$pf = new TestPacketFilter();
	$journal = new ActivationJournal($dir);
	$owner = new PolicyActivation($config,$journal,$pf);
	$owner->apply($initialHash);
	$save(true,20);
	$save(false,null);
	verifyActivation($settings()['source_tracking_timeout'] === 20 && !$settings()['sticky'],'Disabling sticky discarded a global timeout.');
	$timed = $candidate();
	verifyActivation($timed->text === "set timeout src.track 20\n".$initial->text && $timed->sourceTrackingTimeout === 20, 'Timer did not affect the global candidate.');
	verifyActivation(SavedCandidate::fromInput($timed->ruleRevision,$timed->natRevision,$timed->input())->text === $timed->text,'Journal input lost the timeout.');
	rejectActivation(fn()=>$owner->apply($initialHash),DomainException::class);
	$rules = new StoredPolicy($config);
	$rules->replace($rules->read()['revision'],[['enabled'=>true,'action'=>'pass','source'=>'192.0.2.2','destination'=>'any']]);
	$target = $candidate(); $hash = hash('sha256',$target->text);
	$pf->fault = 'before-timeout';
	rejectActivation(fn()=>$owner->apply($hash),Error::class);
	$between = $pf->inspect();
	verifyActivation($owner->status()['pending_sha256'] === $hash && !isset($between['source_tracking_timeout']), 'Interrupted target reported as fully active.');
	$pf->fault = '';
	$pf->native = FsFilterFingerprint::withTimeout($between,19);
	rejectActivation(fn()=>$owner->recover(),DomainException::class);
	$pf->native = $between; $pf->native['filter_sha256'] = str_repeat('e',64);
	rejectActivation(fn()=>$owner->recover(),DomainException::class);
	$pf->native = $between;
	verifyActivation($owner->recover() === $hash && $pf->native['source_tracking_timeout'] === 20, 'Reviewed intermediate rules and predecessor timer failed recovery.');
	$pf->native['source_tracking_timeout'] = 30;
	rejectActivation(fn()=>$owner->recover(),DomainException::class);
	$pf->native['source_tracking_timeout'] = 20;
	verifyActivation($owner->rollback($hash) === $initialHash && !isset($pf->native['source_tracking_timeout']), 'Rollback did not restore historical zero.');
	$owner->apply($hash); $pf->reset();
	verifyActivation($owner->recover() === $hash && $pf->native['source_tracking_timeout'] === 20,'Cold replay omitted the approved timer.');
	$journalPath = $dir.'/firewall-generations.json';
	$body = json_decode(file_get_contents($journalPath),true,flags:JSON_THROW_ON_ERROR);
	$body['current']['native']['source_tracking_timeout'] = 19;
	file_put_contents($journalPath,json_encode($body,JSON_THROW_ON_ERROR));
	rejectActivation(fn()=>$journal->read(),RuntimeException::class);
	$save(true,0); $save(false,null);
	verifyActivation($settings() === $default,'Reset did not recover historical preference revision.');
	foreach (['<srctrack>01</srctrack>','<srctrack>1</srctrack><srctrack>2</srctrack>'] as $bad) {
		try {
			GatewayLoadBalancing::draft(ConfigurationDocument::parse('<freesense format="2.0"><system>'.$bad.'</system></freesense>'));
			throw new LogicException('Invalid timer XML accepted.');
		} catch (InvalidArgumentException) {}
	}
	echo "Global source timeout validation, defaults, isolated draft, stale review, rollback, qualified interrupted apply, drift and cold replay passed.\n";
} finally {
	foreach (glob($dir.'/*') as $path) unlink($path);
	foreach (glob($dir.'/.*') as $path) if (is_file($path)) unlink($path);
	rmdir($dir);
}
