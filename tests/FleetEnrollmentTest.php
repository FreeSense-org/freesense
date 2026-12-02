<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\PairedStatusKey;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Fleet\EnrollmentReply;
use FreeSense\Fleet\JoinProof;
use FreeSense\Fleet\MonitorAccess;
use FreeSense\Fleet\NodeFiles;
use FreeSense\Packages\Fleet\Status;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function fleetCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function fleetRefuses(Closure $operation): void {
	try { $operation(); } catch (RuntimeException|InvalidArgumentException) { return; }
	throw new RuntimeException('Fleet must reject this fixture.');
}

$dir = sys_get_temp_dir() . '/fs-fleet-' . bin2hex(random_bytes(8));
mkdir($dir,0700);
mkdir($dir.'/conf',0700);
mkdir($dir.'/fleet',0700);
putenv('FREESENSE_CONFIG_DIR='.$dir.'/conf');
$store = new ConfigurationStore($dir.'/conf');
$store->initialize();
$files = new NodeFiles($store->directory);
$status = new Status($store);
try {
	$registrations = \FreeSense\Http\Packages\PackageRegistration::installed(dirname(__DIR__).'/src/usr/local');
	fleetCheck(isset($registrations['fleet']), 'System Central Management registration failed.');
	$id = bin2hex(random_bytes(6));
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$hash = hash('sha256',$secret);
	$auth = 'Bearer fsk_'.$id.'_'.$secret;
	$link = 'https://fleet.invalid/fleet/join#' . bin2hex(random_bytes(6)) . '.' . $secret . '.' . bin2hex(random_bytes(32)) . '.d';
	$data = str_repeat('Q',19);
	$key = 'FLT-' . $data . '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[ord(hash('sha256',$data,true)[0])>>3];
	$record = ['version'=>1,'mode'=>'attended','link'=>$link];
	$seed = FactorySeed::parse(json_encode($record),time());
	$good = JoinProof::material($seed,$record,$key);
	fleetCheck(hash_equals($good,hash_hkdf('sha256',$data,32,'FreeSense-Fleet-Node-Join-v1',hex2bin($seed->fingerprint))),
		'Proof material must bind the Factory leaf and separate key.');
	fleetRefuses(fn()=>JoinProof::material($seed,$record,$key.'X'));
	fleetRefuses(fn()=>FactorySeed::parse(json_encode($record+['expires'=>time()-5]),time()));
	fleetRefuses(fn()=>FactorySeed::parse(str_replace('"version":1','"version":1,"version":1',json_encode($record)),time()));
	fleetRefuses(fn()=>FactorySeed::parse(str_replace('fleet.invalid','fleet.invalid:65536',json_encode($record)),time()));
	fleetCheck($status->values()===['state'=>'not enrolled'],'Missing package state must read as not enrolled.');
	PrivateFile::replace($files->seed,json_encode($record));
	fleetCheck($status->values()===['state'=>'seed ready','mode'=>'attended','transport'=>'direct','controller'=>'https://fleet.invalid'],
		'A seed must expose only public mode, transport and controller.');
	$files->write(['version'=>1,'stage'=>'awaiting approval','code'=>'000000','id'=>$id,'eid'=>'e-'.bin2hex(random_bytes(10)),
		'digest'=>hash('sha256','fixture'),'fingerprint'=>bin2hex(random_bytes(32)),'started'=>time(),'key'=>base64_encode(random_bytes(32)),
		'controller_key'=>base64_encode(random_bytes(32)),'material'=>base64_encode($good),'lan'=>'192.0.2.1']);
	fleetCheck($status->values()===['state'=>'awaiting approval','code'=>'000000'],'Pending status shows only the comparison number, no secrets.');
	fleetRefuses(fn()=>$files->finish(str_repeat('0',64)));
	fleetCheck($files->read($files->pending)!==null,'A changed seed must preserve the pending transaction.');
	$files->finish(hash('sha256',$files->read($files->seed)));
	PrivateFile::replace($files->seed,json_encode($record));
	chmod($files->seed,0644);clearstatcache();
	fleetCheck($status->values()===['state'=>'needs attention'],'A public seed must be refused.');
	chmod($files->seed,0600);clearstatcache();
	link($files->seed,$dir.'/alias');clearstatcache();
	fleetRefuses(fn()=>$files->read($files->seed));unlink($dir.'/alias');$files->remove($files->seed);

	$public = ['node'=>'node-'.bin2hex(random_bytes(8)),'controller'=>'https://fleet.invalid','role'=>'monitor','transport'=>'direct'];
	foreach (['<system><user><name>fleet-controller</name></user></system>','<restapi><apitoken><username>other</username></apitoken></restapi>',
		'<restapi/><restapi/>','<fleet/>'] as $collision) {
		$doc = new DOMDocument();$doc->loadXML('<freesense format="2.0">'.$collision.'</freesense>');
		$before = $doc->saveXML();fleetRefuses(fn()=>MonitorAccess::install($doc,$public,$id,$hash));
		fleetCheck($before===$doc->saveXML(),'Existing authority must survive a collision.');
	}
	$physical = bin2hex(random_bytes(6));$expires=time()+900;
	$store->editDocument(fn($doc)=>PairedStatusKey::issue($doc,$physical,bin2hex(random_bytes(32)),$expires,true));
	$store->editDocument(fn($doc)=>MonitorAccess::install($doc,$public,$id,$hash));
	$reverse = $store->document();
	MonitorAccess::retire($reverse,$id,$hash);
	fleetCheck(PairedStatusKey::present($reverse,$physical,$expires),'Fleet leave must preserve independently paired status.');
	PairedStatusKey::retire($reverse,$physical,true);
	fleetCheck(!(new DOMXPath($reverse))->evaluate('boolean(/freesense/restapi/enable)'), 'The last managed owner must retire temporary API enablement.');
	$store->editDocument(fn($doc)=>PairedStatusKey::retire($doc,$physical,true));
	// A WebUI sign-in stores a session record without enabling the REST API: the join page itself is behind one.
	$sessions = new \FreeSense\Auth\SessionKeys($dir);
	foreach (['no REST API settings'=>'', 'paired status'=>'pair'] as $case=>$pair) {
		$signedIn = new DOMDocument();$signedIn->loadXML('<freesense format="2.0"><system/></freesense>');
		if ($pair !== '') PairedStatusKey::issue($signedIn,bin2hex(random_bytes(6)),bin2hex(random_bytes(32)),time()+900,true);
		$sessions->mint($signedIn,'admin',time());
		MonitorAccess::install($signedIn,$public,$id,$hash);
		fleetCheck(MonitorAccess::membership($signedIn)!==null,"A signed-in administrator must be able to join ($case).");
		MonitorAccess::retire($signedIn,$id,$hash);
		$left = new DOMXPath($signedIn);
		fleetCheck($left->query('/freesense/restapi/apitoken[session]')->length===1,"Leaving must keep the browser session ($case).");
		fleetCheck($pair !== '' || !$left->evaluate('boolean(/freesense/restapi/enable)'),'Leaving must not leave the REST API enabled for a browser session.');
	}
	fleetCheck(ApiIdentity::authenticate($store->document(),$auth,time())===null,'XML alone cannot activate a Fleet credential.');
	$identity = ['version'=>1,'key_id'=>$id,'verifier'=>$hash,'local_private_key'=>base64_encode(random_bytes(32)),
		'local_fingerprint'=>bin2hex(random_bytes(32)),'controller_fingerprint'=>bin2hex(random_bytes(32)),
		'membership'=>['node'=>$public['node'],'controller_key'=>base64_encode(random_bytes(32))]];
	PrivateFile::replace($files->directory.'/identity.json',json_encode($identity));
	$who = ApiIdentity::authenticate($store->document(),$auth,time());
	fleetCheck($who?->allows(ApiPermission::Interfaces) && !$who->allows(ApiPermission::EditRules),'Physical unpair must preserve an independent monitor-only key.');
	fleetCheck(!$who->allowsPackage('packages.fleet','page-system-fleet-controller',true),'Fleet monitor must lack controller permissions.');
	$doc = $store->document();
	fleetCheck(\FreeSense\Fleet\NodeCallback::authorizes($doc,$auth,false) && !\FreeSense\Fleet\NodeCallback::authorizes($doc,$auth,true),
		'A monitor was admitted to managed DNS.');
	$managed = clone $doc;
	$xp = new DOMXPath($managed);
	$xp->query('/freesense/fleet/role')->item(0)->textContent = 'managed';
	$xp->query('/freesense/fleet/managed')->item(0)->textContent = 'fleet-managed-v1';
	fleetCheck(!\FreeSense\Fleet\NodeCallback::authorizes($managed,$auth,true),'An XML edit elevated a monitor without a matching private enrollment.');
	$managedIdentity = $identity;
	$managedIdentity['membership']['role'] = 'managed';
	PrivateFile::replace($files->directory.'/identity.json',json_encode($managedIdentity));
	$store->save($managed->saveXML());
	$nodeId = $public['node'];
	require __DIR__.'/AccountFakeSystem.php';
	$fake = new AccountFakeSystem($dir.'/os');
	mkdir($dir.'/os/etc/ssh',0700);
	$service = new \FreeSense\Auth\Accounts\AccountService($store,new \FreeSense\Auth\Accounts\AccountOs($fake->run(),$dir.'/os'),
		new \FreeSense\Auth\Accounts\BcryptHasher(4),sshTwoFactor:new \FreeSense\System\Ssh\SshTwoFactorService($fake->run(),$dir.'/os'));
	$userName = 'fleet-user-support';
	$getUser = static fn() => \FreeSense\Fleet\NodeUsers::preview($store->document(),$nodeId,['name'=>$userName]);
	$authorizeUser = static function (DOMDocument $d) use ($files,$nodeId): string {
		if (!\FreeSense\Fleet\NodeUsers::enabled($files,$d)) throw new DomainException('Consent withdrawn.');
		return $nodeId;
	};
	fleetCheck(!\FreeSense\Fleet\NodeUsers::enabled($files,$managed),'Account access requires separate local consent.');
	\FreeSense\Fleet\NodeUsers::consent($files,$managed,true);
	$preview = $getUser();
	fleetCheck($preview['state'] === 'available','Expected an available namespaced account.');
	$create = ['name'=>$userName,'description'=>'Remote support','disabled'=>false,'revision'=>$preview['revision'],'password'=>'temporary test password'];
	$fake->failOn = 'useradd';
	try { \FreeSense\Fleet\NodeUsers::apply($store,$authorizeUser,$create,$service); throw new LogicException('Failed native account creation was accepted.'); } catch (RuntimeException) {}
	$fake->failOn = null;
	fleetCheck($getUser()['state'] === 'available' && !isset($fake->users[$userName]),'Native rollback left an owner or an OS account.');
	$attempts = 0;
	try {
		\FreeSense\Fleet\NodeUsers::apply($store,static function() use (&$attempts,$nodeId): string {
			if (++$attempts > 1) throw new DomainException('Permission withdrawn before save.');
			return $nodeId;
		},$create,$service);
		throw new LogicException('Account creation failed to reauthorize under the writer lock.');
	} catch (DomainException) {}
	$user = \FreeSense\Fleet\NodeUsers::apply($store,$authorizeUser,$create,$service);
	fleetCheck($user['state'] === 'owned' && isset($fake->users[$userName]),'Native provisioning did not record ownership.');
	$change = ['name'=>$userName,'description'=>'On hold','disabled'=>true,'revision'=>$getUser()['revision']];
	$user = \FreeSense\Fleet\NodeUsers::apply($store,$authorizeUser,$change,$service);
	fleetCheck($user['disabled'] && $user['description'] === 'On hold','Owned update failed.');
	try { \FreeSense\Fleet\NodeUsers::apply($store,$authorizeUser,$change,$service); throw new LogicException('Stale preview accepted.'); } catch (DomainException) {}
	$edited = $store->document();
	(new DOMXPath($edited))->query('/freesense/system/user[name="fleet-user-support"]/descr')->item(0)->textContent = 'Local change';
	fleetCheck(\FreeSense\Fleet\NodeUsers::preview($edited,$nodeId,['name'=>$userName])['state'] === 'conflict','A local change was ignored.');
	\FreeSense\Fleet\NodeUsers::release($edited,$userName);
	fleetCheck(\FreeSense\Fleet\NodeUsers::preview($edited,$nodeId,['name'=>$userName])['state'] === 'conflict','A local account was adopted.');
	\FreeSense\Fleet\NodeUsers::consent($files,$managed,false);
	$store->save($managed->saveXML());
	fleetCheck(!\FreeSense\Fleet\NodeBackup::enabled($files,$managed),'Managed enrollment implicitly enabled a full configuration backup.');
	fleetRefuses(fn() => \FreeSense\Fleet\NodeBackup::export($store,$managed,$nodeId));
	$consent = \FreeSense\Fleet\NodeBackup::status($files,$managed);
	$adminId = bin2hex(random_bytes(6));
	$adminSecret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$adminToken = $managed->getElementsByTagName('restapi')->item(0)->appendChild($managed->createElement('apitoken'));
	foreach (['id'=>$adminId,'hash'=>hash('sha256',$adminSecret),'username'=>'admin'] as $name=>$value) $adminToken->appendChild($managed->createElement($name,$value));
	$store->save($managed->saveXML());
	$administrator = static fn(DOMDocument $d) => ApiIdentity::authenticate($d,'Bearer fsk_'.$adminId.'_'.$adminSecret,time());
	$suspend=\FreeSense\Http\System\FleetChangeForm::Suspend;
	$resume=\FreeSense\Http\System\FleetChangeForm::Resume;
	$pause=static fn(?int $now=null):array=>\FreeSense\Fleet\NodeChangePause::status($files,$managed,$now);
	$base=$pause(); $payload=['revision'=>$base['revision'],'hours'=>2,'reason'=>'Local recovery exercise'];
	try { $suspend->execute($store,$payload,static fn()=>$who); throw new LogicException('A scoped actor suspended controller changes.'); }
	catch (\FreeSense\Http\FormError $e) { fleetCheck($e->status===403,'Pause requires a local full administrator.'); }
	try { $suspend->execute($store,['hours'=>25]+$payload,$administrator); throw new LogicException('Unbounded suspension accepted.'); }
	catch (\FreeSense\Http\FormError $e) { fleetCheck($e->status===422,'Duration validation failed.'); }
	$foreignDoc=clone $managed;
	$xpForeign=new DOMXPath($foreignDoc);
	$xpForeign->query('/freesense/fleet/role')->item(0)->textContent='monitor';
	$xpForeign->query('/freesense/fleet/managed')->item(0)->textContent='fleet-monitor-v1';
	$beforePause=$store->read();$suspend->execute($store,$payload,$administrator);$paused=$pause();
	fleetCheck($paused['active'] && $paused['reason']===$payload['reason'] && $paused['by']==='admin' && $store->read()===$beforePause,'Pause affected configuration or lost local provenance.');
	fleetCheck(!\FreeSense\Fleet\NodeChangePause::status($files,$foreignDoc)['active'],'A managed pause leaked into monitor enrollment.');
	fleetCheck($pause($paused['until']-1)['active'] && !$pause($paused['until'])['active'] && !$pause($paused['until'])['reason'],'Expiry boundary failed.');
	try { $resume->execute($store,['revision'=>$base['revision']],$administrator); throw new LogicException('Old revision resumed controller changes.'); }
	catch (\FreeSense\Http\FormError $e) { fleetCheck($e->status===409,'Stale pause revision accepted.'); }
	$resume->execute($store,['revision'=>$paused['revision']],$administrator);
	fleetCheck(!$pause()['active'] && $pause()['revision']!==$base['revision'],'Resume did not prevent replay of a former grant.');
	PrivateFile::replace($files->directory.\FreeSense\Fleet\NodeChangePause::FILE,'{broken');
	fleetCheck($pause()['fault'] && $pause()['active'],'A damaged suspension opened writes.');
	$resume->execute($store,['revision'=>$pause()['revision']],$administrator);
	fleetCheck(!$pause()['fault'],'Local recovery failed to replace a damaged pause.');
	\FreeSense\Fleet\NodeChangePause::detach($files);
	fleetCheck(!file_exists($files->directory.\FreeSense\Fleet\NodeChangePause::FILE),'Detaching kept the suspension record.');
	$accountConsent = \FreeSense\Http\Accounts\AccountsForm::FleetConsent;
	$accountFields = ['revision'=>\FreeSense\Fleet\NodeUsers::consentRevision($files,$managed),'enabled'=>true];
	try { $accountConsent->execute($store,$accountFields,static fn() => $who); throw new LogicException('A scoped key issued account consent.'); }
	catch (\FreeSense\Http\FormError $e) { fleetCheck($e->status === 403,'Account consent requires a full administrator.'); }
	$accountConsent->execute($store,$accountFields,$administrator);
	fleetCheck(\FreeSense\Fleet\NodeUsers::enabled($files,$managed),'Local account consent did not take effect.');
	try { $accountConsent->execute($store,$accountFields,$administrator); throw new LogicException('Account consent replayed.'); }
	catch (\FreeSense\Http\FormError $e) { fleetCheck($e->status === 409,'Account consent requires current state.'); }
	\FreeSense\Fleet\NodeUsers::consent($files,$managed,false);
	$command = \FreeSense\Http\Backup\BackupForm::FleetConsent;
	$fields = ['enabled'=>true,'revision'=>$consent['revision']];
	try { $command->execute($store,$fields,static fn() => $who); throw new LogicException('A Fleet-scoped actor granted full backup access.'); }
	catch (\FreeSense\Http\FormError $e) { fleetCheck($e->status === 403,'Expected full administrator check.'); }
	fleetCheck($command->execute($store,$fields,$administrator)['enabled'],'An authorized operator could not enable backup access.');
	try { $command->execute($store,$fields,$administrator); throw new LogicException('The stale consent was reused.'); }
	catch (\FreeSense\Http\FormError $e) { fleetCheck($e->status === 409,'Expected a stale consent conflict.'); }
	$backup = \FreeSense\Fleet\NodeBackup::export($store,$managed,$nodeId);
	fleetCheck(\FreeSense\Fleet\NodeBackup::unpack((object)$backup,$nodeId) === $store->read(),'Enrolled configuration did not round-trip as a complete System backup.');
	foreach (['sha256'=>str_repeat('f',64),'node'=>'node-0000000000000000','content'=>'broken','format'=>'1.2','bytes'=>4194305] as $field=>$bad) {
		fleetRefuses(fn() => \FreeSense\Fleet\NodeBackup::unpack((object)array_replace($backup,[$field=>$bad]),$nodeId));
	}
	$other = $managedIdentity;
	$other['controller_fingerprint'] = bin2hex(random_bytes(32));
	PrivateFile::replace($files->directory.'/identity.json',json_encode($other));
	fleetCheck(!\FreeSense\Fleet\NodeBackup::enabled($files,$managed),'Another controller reused the administrator consent.');
	PrivateFile::replace($files->directory.'/identity.json',json_encode($managedIdentity));
	fleetCheck(!\FreeSense\Fleet\NodeBackup::enabled($files,$doc),'Monitor XML retained managed backup consent.');
	\FreeSense\Fleet\NodeBackup::disable($files);
	fleetRefuses(fn() => \FreeSense\Fleet\NodeBackup::export($store,$managed,$nodeId));
	$store->save($doc->saveXML());
	fleetCheck(\FreeSense\Fleet\NodeCallback::authorizes($managed,$auth,true) && !\FreeSense\Fleet\NodeCallback::authorizes($managed,'Bearer incorrect',true)
		&& !ApiIdentity::authenticate($managed,$auth,time())->allows(ApiPermission::EditRules),'Managed DNS lost scope, identity verification or general API read-only enforcement.');
	PrivateFile::replace($files->directory.'/identity.json',json_encode($identity));
	(new DOMXPath($doc))->query('/freesense/system/user[name="fleet-controller"]')->item(0)->appendChild($doc->createElement('priv','api-firewall-write'));
	fleetCheck(ApiIdentity::authenticate($doc,$auth,time())===null,'Changed owner grants must refuse the marked credential.');
	PrivateFile::replace($files->directory.'/identity.json',json_encode($identity+['retiring'=>true]));
	fleetCheck(ApiIdentity::resume($store->document(),$who->credentialBinding(),time())===null,'Interrupted leave must invalidate even an established subscription.');
	$publicKey = base64_encode(random_bytes(32));
	fleetRefuses(fn()=>EnrollmentReply::verify(['role'=>'managed'], $publicKey));
	echo "Factory validation, private handoff, scoped monitor registration, coexistence and retirement passed.\n";
} finally {
	$entries = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($entries as $entry) $entry->isDir() && !$entry->isLink() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	rmdir($dir);
}
