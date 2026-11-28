<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\{ApiIdentity,ApiPermission,KeyRecipients,PersonalKeyIssuer};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Accounts\{CreatePersonalKeyForm, KeyRecipientView};
use FreeSense\Http\{FormError, FormInput};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function assertAdminKey(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); }
function adminIssue(ConfigurationStore $store,string $header,array $input,bool $all=true): array {
	$form=new CreatePersonalKeyForm($all);
	$values=FormInput::read(['CONTENT_TYPE'=>'application/json'],$form->schema(),json_encode($input,JSON_THROW_ON_ERROR));
	return $form->execute($store,$values,static function(DOMDocument $doc) use($form,$header):ApiIdentity {
		$user=ApiIdentity::authenticate($doc,$header,time());
		if (!$user?->allows($form->permission())) throw new FormError(403,'forbidden','Access changed.');
		return $user;
	});
}
if (($argv[1] ?? '')==='race') {
	$job=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR);
	try { adminIssue(new ConfigurationStore($argv[2]),$job['header'],$job['body']); echo '200'; }
	catch (FormError $error) { echo $error->status; }
	exit;
}

$dir=realpath(sys_get_temp_dir()).'/fs-admin-keys-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store=new ConfigurationStore($dir);
	$doc=new DOMDocument(); $doc->loadXML('<freesense format="2.0"><system/><restapi><enable/></restapi></freesense>');
	$system=$doc->getElementsByTagName('system')->item(0); $api=$doc->getElementsByTagName('restapi')->item(0); $headers=[];
	foreach (['issuer','recipient','readonly-user','machine','disabled','external','no-access','recipient-extra','fleet-controller','freesense-console-status'] as $n=>$name) {
		$user=$system->appendChild($doc->createElement('user'));
		$user->appendChild($doc->createElement('name',$name));
		if ($name!=='external') $user->appendChild($doc->createElement('uid',(string)($n+51)));
		if ($name!=='no-access') $user->appendChild($doc->createElement('priv','page-system-restapi-keys'));
		if ($name==='machine' || $name==='disabled') $user->appendChild($doc->createElement($name==='machine'?'managed':'disabled'));
		if ($name==='readonly-user') $user->appendChild($doc->createElement('priv','user-config-readonly'));
		if (in_array($name,['issuer','recipient','readonly-user'],true)) $user->appendChild($doc->createElement('priv','page-services-dnsresolver'));
		if ($name==='recipient') {
			$user->appendChild($doc->createElement('priv','page-services-dnsresolver-advanced'));
			$user->appendChild($doc->createElement('priv','page-diagnostics-showstates'));
			$user->appendChild($doc->createElement('expires',gmdate('Y-m-d H:i:s',time()+4*86400).' UTC'));
		}
	}
	$group=$system->appendChild($doc->createElement('group'));
	foreach (['scope'=>'local','name'=>'key-operators','member'=>'51','priv'=>'page-system-restapi'] as $k=>$v) $group->appendChild($doc->createElement($k,$v));
	foreach (['admin','scope-read','scope-other','readonly','managed','ordinary','full'] as $i=>$role) {
		$id=sprintf('%012x',$i+1); $suffix=rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$headers[$role]='Bearer fsk_'.$id.'_'.$suffix;
		$key=$api->appendChild($doc->createElement('apitoken'));
		$fields=['username'=>$role==='ordinary'?'recipient':'issuer','id'=>$id,'hash'=>hash('sha256',$suffix)];
		if ($role!=='full') $fields['scopes']=match($role){'scope-read'=>'users:read','scope-other'=>'services.dns:read',default=>'users:write services.dns:read'};
		if ($role==='readonly') $fields['readonly']='';
		if ($role==='managed') $fields['managed']='fixture';
		if ($role==='admin') $fields['expires']=(string)(time()+10*86400);
		foreach ($fields as $k=>$v) $key->appendChild($doc->createElement($k,$v));
	}
	$store->save($doc->saveXML());
	$identity=static fn(DOMDocument $doc,string $who)=>ApiIdentity::authenticate($doc,$headers[$who] ?? $who,time());
	$draft=static function(string $who,?int $uid) use($store,$identity):array {
		$doc=$store->document(); return (new PersonalKeyIssuer($doc,$identity($doc,$who),$uid))->draft();
	};
	$deny=static function(string $who,array $body,int $status) use($headers,$store):void {
		try { adminIssue($store,$headers[$who],$body); throw new RuntimeException('Unexpected administrator issuance.'); }
		catch (FormError $e) { assertAdminKey($e->status===$status,'Unexpected rejection status.'); }
	};
	$admin=$identity($doc,'admin');
	assertAdminKey($admin->allows(ApiPermission::CreateAdminApiKey) && $identity($doc,'full')->allows(ApiPermission::CreateAdminApiKey),'Direct/group administration lost.');
	$list=(new KeyRecipients($doc,$admin))->search('',time());
	$large=clone $doc;
	$section=$large->getElementsByTagName('system')->item(0);
	for ($n=0;$n<26;$n++) {
		$user=$section->appendChild($large->createElement('user'));
		foreach (['name'=>sprintf('search-%02d',$n),'uid'=>(string)(200+$n),'priv'=>'page-system-restapi-keys'] as $field=>$value) $user
			->appendChild($large->createElement($field,$value));
	}
	$bounded=(new KeyRecipients($large,$admin))->search('search-',time());
	assertAdminKey($bounded['more'] && count($bounded['owners'])===20 && $bounded['owners'][0]['name']==='search-00','Directory results exceeded the page or lost stable order.');
	assertAdminKey(array_column($list['owners'],'name')===['issuer','readonly-user','recipient','recipient-extra'],'Private or ineligible owners entered selection.');
	$initial=$draft('admin',52);
	$body=['recipientUid'=>52,'revision'=>$initial['revision'],'description'=>'DNS support','scopeMode'=>'limited','scopes'=>['services.dns:read','users:write'],'readonly'=>false];
	foreach (['ordinary','readonly','scope-read','scope-other','managed'] as $who) $deny($who,$body,403);
	foreach ([['scopes'=>['services.dns:write']],['scopeMode'=>'full','scopes'=>[]],['expiresDays'=>6],['owner'=>'issuer']] as $bad) $deny('admin',$bad+$body,422);
	$deny('admin',['recipientUid'=>53]+$body,409);
	$ro=$draft('admin',53);
	$deny('admin',['recipientUid'=>53,'revision'=>$ro['revision']]+$body,422);
	foreach ([54,55,56,57] as $unavailable) assertAdminKey(KeyRecipientView::read($doc,$admin,['uid'=>(string)$unavailable])->packet()['status']===404,'Unavailable owner admitted.');
	$store->editDocument(static function(DOMDocument $doc):void {
		(new DOMXPath($doc))->query('/freesense/system/user[name="recipient"]/uid')->item(0)->textContent='152';
	});
	$deny('admin',$body,409); $deny('admin',['recipientUid'=>152]+$body,409);
	$body['recipientUid']=152; $body['revision']=$draft('admin',152)['revision'];
	$receipt=adminIssue($store,$headers['admin'],$body); $bearer='Bearer '.$receipt['token']; $after=$store->document();
	$child=$identity($after,$bearer);
	assertAdminKey($child?->username==='recipient' && $child->allows(ApiPermission::Resolver) && !$child->allows(ApiPermission::DnsAdvanced)
		&& !$child->allows(ApiPermission::EditResolver) && !$child->allows(ApiPermission::CreateAdminApiKey),'Same-area scope or subject grant ceiling escaped.');
	assertAdminKey($child->expires===$initial['expires'] && $child->expires<$admin->expires,'Recipient expiry was not retained.');
	assertAdminKey(!str_contains($after->saveXML(),substr($receipt['token'],17)),'One-time credential persisted.');
	// Stored ceilings fail closed on malformed restore input. Recipient account changes immediately narrow live requests.
	foreach (['missing-uid','duplicate-limit','bad-grant','readonly'] as $case) {
		$copy=clone $after; $find=new DOMXPath($copy);
		$node=$find->query('/freesense/restapi/apitoken[id='.DOMXPath::quote($receipt['id']).']')->item(0);
		switch ($case) {
			case 'missing-uid': $node->getElementsByTagName('owneruid')->item(0)->remove(); break;
			case 'duplicate-limit': $node->appendChild($copy->createElement('grantlimit')); break;
			case 'bad-grant': $node->getElementsByTagName('grantlimit')->item(0)->appendChild($copy->createElement('extension')); break;
			case 'readonly': $find->query('/freesense/system/user[name="recipient"]')->item(0)->appendChild($copy->createElement('priv','user-config-readonly')); break;
		}
		$changed=$identity($copy,$bearer);
		assertAdminKey($case==='readonly' ? ($changed?->allows(ApiPermission::Resolver) && !$changed->allows(ApiPermission::CreateOwnApiKey)) : $changed===null,
			'An invalid ceiling or new account readonly flag failed open.');
	}
	$nested=['description'=>'Nested read','scopeMode'=>'limited','scopes'=>['services.dns:read'],'readonly'=>false,'revision'=>$draft($bearer,null)['revision']];
	$next=adminIssue($store,$bearer,$nested,false); $nextBearer='Bearer '.$next['token'];
	assertAdminKey(!$identity($store->document(),$nextBearer)->allows(ApiPermission::DnsAdvanced),'Personal reissuance widened a delegated boundary.');
	// A new, unscoped administrator key still carries the common grant ceiling and forced read-only state.
	$ro=$draft('full',53);
	$read=adminIssue($store,$headers['full'],['recipientUid'=>53,'revision'=>$ro['revision'],'description'=>'Read-only audit','scopeMode'=>'full','scopes'=>[],'readonly'=>true]);
	$reader=$identity($store->document(),'Bearer '.$read['token']);
	assertAdminKey($reader?->allows(ApiPermission::Resolver) && !$reader->allows(ApiPermission::EditResolver)
		&& !$reader->allows(ApiPermission::CreateOwnApiKey),'Readonly recipient gained writes.');
	$store->editDocument(static function(DOMDocument $doc):void {
		$path=new DOMXPath($doc); $api=$path->query('/freesense/restapi')->item(0);
		for ($n=(int)$path->evaluate('count(apitoken[username="recipient"])',$api);$n<19;$n++) {
			$key=$api->appendChild($doc->createElement('apitoken'));
			foreach (['username'=>'recipient','id'=>sprintf('%012x',100+$n),'revoked'=>'1'] as $k=>$v) $key->appendChild($doc->createElement($k,$v));
		}
	});
	$body['revision']=$draft('admin',152)['revision']; $children=[];
	for ($n=0;$n<2;$n++) {
		$proc=proc_open([PHP_BINARY,__FILE__,'race',$dir],[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],$pipes);
		$children[]=[$proc,$pipes];
	}
	foreach ($children as [$proc,$pipes]) { fwrite($pipes[0],json_encode(['header'=>$headers['admin'],'body'=>$body])); fclose($pipes[0]); }
	$status=[];
	foreach ($children as [$proc,$pipes]) { $status[]=stream_get_contents($pipes[1]); fclose($pipes[1]); assertAdminKey(proc_close($proc)===0,'Worker failed.'); }
	sort($status); assertAdminKey($status===['200','409'] && $draft('admin',152)['atLimit'],'A race exceeded the recipient key cap.');
	$store->editDocument(static function(DOMDocument $doc):void {
		(new DOMXPath($doc))->query('/freesense/system/user[name="recipient"]/uid')->item(0)->textContent='252';
	});
	$end=$store->document();
	$inventory=(new \FreeSense\Auth\ApiKeyInventory($end,$identity($end,'admin'),true))->read(1,time());
	$rows=array_column($inventory['keys'],null,'id');
	assertAdminKey($rows[$receipt['id']]['state']==='unavailable' && $rows[$next['id']]['state']==='unavailable','Recreated-owner credentials still appeared active.');
	assertAdminKey($identity($end,$bearer)===null && $identity($end,$nextBearer)===null && $identity($end,'admin')!==null,'A recreated owner recovered a delegated bearer.');
	echo "Admin key issuance verified user search, exact grants, scope and UID binding, account expiry, recursive attenuation, concurrent quota and protected delivery.\n";
} finally {
	foreach(new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		if ($file->isDir()) rmdir($file->getPathname()); else unlink($file->getPathname());
	}
	rmdir($dir);
}
