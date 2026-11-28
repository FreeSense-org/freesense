<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\{ApiIdentity,ApiKeyInventory,PersonalApiKeys};
use FreeSense\Config\{ConfigurationDocument,ConfigurationStore};
use FreeSense\Http\Accounts\ApiKeyBulkForm;
use FreeSense\Http\{FormError, FormInput, ManagementRoute};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function bulkCheck(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); }

// Keys 1 (admin), 2-3 (other, active, described), 4 (other, expired), 5 (other, read-only), 6.. (other, filler for paging).
$build = static function(): array {
	$doc = ConfigurationDocument::parse('<freesense format="2.0"><system>
		<user><name>lead</name><uid>42</uid><priv>page-system-restapi-keys</priv><priv>page-system-restapi</priv></user>
		<user><name>other</name><uid>43</uid><priv>page-system-restapi-keys</priv></user>
		</system><restapi><enable/></restapi></freesense>');
	$api = $doc->getElementsByTagName('restapi')->item(0);
	$headers = [];
	for ($i=1; $i<=30; $i++) {
		$key = $api->appendChild($doc->createElement('apitoken'));
		$id = sprintf('%012x',$i);
		$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$headers[$i] = 'Bearer fsk_'.$id.'_'.$secret;
		$fields = ['username'=>$i===1 ? 'lead' : 'other','id'=>$id,'descr'=>$i===2 ? 'Ansible on mgmt01' : 'key '.$i,'hash'=>hash('sha256',$secret),'created'=>'1700000000'];
		if ($i===4) $fields['expires'] = '1700000100';
		foreach ($fields as $field=>$value) $key->appendChild($doc->createElement($field,$value));
		if ($i===5) $key->appendChild($doc->createElement('readonly'));
		if ($i===3) $key->appendChild($doc->createElement('scopes','status:read firewall.aliases:write'));
	}
	return [$doc,$headers];
};
[$doc,$headers] = $build();
$now = 1800000000;
$admin = ApiIdentity::authenticate($doc,$headers[1],$now);
bulkCheck($admin !== null,'The administrator key authenticates.');
$all = static fn() => new ApiKeyInventory($doc,$admin,true);
$ids = static fn(array $page): array => array_column($page['keys'],'id');

// 1. Search, state and access filters run over the whole inventory before paging.
$whole = $all()->read(1,$now);
bulkCheck($whole['total']===30 && count($whole['keys'])===20,'Unfiltered paging is unchanged.');
$byText = $all()->read(1,$now,['q'=>'ansible']);
bulkCheck($ids($byText)===['000000000002'] && $byText['total']===1 && $byText['keys'][0]['description']==='Ansible on mgmt01','Description search finds a key on any page.');
bulkCheck($ids($all()->read(1,$now,['q'=>'00000000001e']))===['00000000001e'],'Key ID search finds a key from the second page.');
bulkCheck($all()->read(1,$now,['q'=>'LEAD'])['total']===1 && $all()->read(1,$now,['q'=>'other'])['total']===29,'Owner search is case-insensitive.');
bulkCheck($ids($all()->read(1,$now,['state'=>'expired']))===['000000000004'] && $all()->read(1,$now,['state'=>'revoked'])['total']===0,'The state filter uses the computed state.');
bulkCheck($ids($all()->read(1,$now,['access'=>'ro']))===['000000000005'] && $all()->read(1,$now,['access'=>'rw'])['total']===29,'The access filter splits read-only keys.');
bulkCheck($all()->read(2,$now,['access'=>'rw'])['total']===29 && count($all()->read(2,$now,['access'=>'rw'])['keys'])===9,'Filtered results are paged by the filtered total.');
bulkCheck($all()->read(1,$now,['q'=>'no-such-key'])['keys']===[] ,'A search without a match is an empty page.');
foreach ([['state'=>'bogus'],['access'=>'x'],['q'=>str_repeat('a',65)]] as $bad) {
	try { $all()->read(1,$now,$bad); throw new RuntimeException('A bad filter must be refused.'); } catch (InvalidArgumentException) {}
}
$row = array_column($whole['keys'],null,'id')['000000000003'];
bulkCheck($row['scopes']===['Status (read)','Firewall aliases (write)'] && $row['restricted']===true && $row['created']===1700000000,
	'A row carries its scopes for the details view.');
$pasted = array_column($whole['keys'],null,'id')['000000000001'];
bulkCheck($pasted['description']==='key 1' || $pasted['description']===null,'A description is listed.');
bulkCheck(!str_contains(json_encode($whole),'fsk_') && !str_contains(json_encode($whole),'hash'),'No credential material appears in a row.');
$mineActor = ApiIdentity::authenticate($doc,$headers[2],$now);
bulkCheck((new ApiKeyInventory($doc,$mineActor,false))->read(1,$now,['q'=>'lead'])['total']===0,'The personal inventory never searches other owners.');
foreach (['q=x','state=revoked','access=ro','page=2&q=a'] as $query) { ManagementRoute::AllKeyInventory->query($query); ManagementRoute::MyKeyInventory->query($query); }
foreach (['state=wrong','access=zz','q='.str_repeat('a',65),'q=a%20b%3Bc','user=x'] as $bad) {
	try { ManagementRoute::AllKeyInventory->query($bad); throw new RuntimeException("Query $bad must be refused."); } catch (InvalidArgumentException) {}
}

// 2. Revocation of a revoked key is not offered any more, deletion is offered for every listed key.
$items = static function(array $page, array $wanted): array {
	$list = [];
	foreach ($page['keys'] as $key) if (in_array($key['id'],$wanted,true)) $list[] = ['id'=>$key['id'],'revision'=>$key['revision']];
	return $list;
};
bulkCheck(isset(array_column($whole['keys'],null,'id')['000000000004']['revision']),'An expired key has a revision so it can be deleted.');
$doomed = $items($whole,['000000000002','000000000003','000000000004']);
$result = $all()->revokeMany($doomed,$now);
bulkCheck($result===['revoked'=>3,'current'=>false],'Revoking three keys, one of them expired, revokes all three: '.json_encode($result));
$after = array_column($all()->read(1,$now)['keys'],null,'id');
bulkCheck($after['000000000002']['state']==='revoked' && $after['000000000003']['state']==='revoked' && $after['000000000004']['state']==='revoked','Revoked keys stay listed.');
try { $all()->revokeMany($items($all()->read(1,$now),['000000000002']),$now); throw new RuntimeException('Revoking only revoked keys must fail.'); } catch (DomainException) {}

// 3. Atomic: one stale approval changes nothing.
$page = $all()->read(1,$now);
$mixed = $items($page,['000000000005','000000000006']);
$mixed[1]['revision'] = str_repeat('0',64);
$text = $doc->saveXML();
foreach ([fn()=>$all()->revokeMany($mixed,$now),fn()=>$all()->deleteMany($mixed)] as $run) {
	try { $run(); throw new RuntimeException('A stale approval must refuse the whole selection.'); } catch (DomainException) {}
	bulkCheck($doc->saveXML()===$text,'A refused selection writes nothing.');
}
$twice = $items($page,['000000000005']); $twice[] = $twice[0];
foreach ([[],array_fill(0,51,$twice[0]),$twice] as $bad) {
	try { $all()->deleteMany($bad); throw new RuntimeException('A bad selection must be refused.'); } catch (DomainException) {}
}
bulkCheck($doc->saveXML()===$text,'Refused selections left the configuration alone.');
try { (new ApiKeyInventory($doc,$mineActor,false))->deleteMany($items($page,['000000000001']));
	throw new RuntimeException('A personal inventory must not delete another owner key.'); } catch (DomainException) {}
$readonlyActor = ApiIdentity::authenticate($doc,$headers[5],$now);
try { (new ApiKeyInventory($doc,$readonlyActor,true))->deleteMany($items($page,['000000000006']));
	throw new RuntimeException('A read-only key must not delete.'); } catch (DomainException) {}

// 4. Delete: revoked or active keys are removed for good; deleting the signed-in key reports it.
$count = (int)(new DOMXPath($doc))->evaluate('count(/freesense/restapi/apitoken)');
$gone = $all()->deleteMany($items($page,['000000000002','000000000006','000000000001']));
bulkCheck($gone===['deleted'=>3,'current'=>true],'Deleting the signed-in key says so: '.json_encode($gone));
bulkCheck((int)(new DOMXPath($doc))->evaluate('count(/freesense/restapi/apitoken)')===$count-3
	&& ApiIdentity::authenticate($doc,$headers[6],$now)===null && ApiIdentity::authenticate($doc,$headers[2],$now)===null,
	'Deleted keys no longer authenticate and are gone from the configuration.');
bulkCheck($all()->read(1,$now)['total']===27 && ApiIdentity::authenticate($doc,$headers[7],$now)!==null,'Other keys are untouched.');

// 5. Personal inventory bulk delete reaches only the caller's keys.
[$doc2,$headers2] = $build();
$self = ApiIdentity::authenticate($doc2,$headers2[7],$now);
$personal = new ApiKeyInventory($doc2,$self,false);
$mine = $personal->read(1,$now);
bulkCheck($mine['total']===29 && !isset($mine['keys'][0]['owner']),'The personal inventory lists the owner keys only.');
$out = $personal->deleteMany($items($mine,['000000000008','000000000009']));
bulkCheck($out===['deleted'=>2,'current'=>false] && $personal->read(1,$now)['total']===27,'Personal bulk delete removes the selected keys.');
bulkCheck((new PersonalApiKeys($doc2,$self))->read($now)['total']===27,'Account Security sees the same inventory.');

// 6. The commands: schema, grants, the store path and the id:revision wire format.
$dir = sys_get_temp_dir().'/fs20-bulk-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	foreach ([[true,ApiKeyBulkForm::REVOKE,'/api/v1/system/rest-api/keys/bulk-revoke'],[true,ApiKeyBulkForm::DELETE,'/api/v1/system/rest-api/keys/bulk-delete'],
		[false,ApiKeyBulkForm::REVOKE,'/api/v1/system/rest-api/my-keys/bulk-revoke'],
			[false,ApiKeyBulkForm::DELETE,'/api/v1/system/rest-api/my-keys/bulk-delete']] as [$scope,$action,$path]) {
		$form = new ApiKeyBulkForm($scope,$action);
		$schema = $form->schema();
		bulkCheck($form->path()===$path && $schema['fields']['keys']['maxItems']===50 && $schema['fields']['confirmation']['choices']===[$action]
			&& $form->permission()===($scope ? FreeSense\Auth\ApiPermission::RevokeApiKey : FreeSense\Auth\ApiPermission::RevokeOwnApiKeys),'The command is registered with its grant.');
	}
	$store = new ConfigurationStore($dir);
	$store->initialize();
	[$doc3,$headers3] = $build();
	$store->save($doc3->saveXML());
	$authorize = static fn(DOMDocument $d) => ApiIdentity::authenticate($d,$headers3[1],time());
	$view = (new ApiKeyInventory($store->document(),ApiIdentity::authenticate($store->document(),$headers3[1],time()),true))->read(1,time());
	$wire = array_map(static fn(array $k): string => $k['id'].':'.$k['revision'],array_slice($view['keys'],1,3));
	$delete = new ApiKeyBulkForm(true,ApiKeyBulkForm::DELETE);
	$submit = static fn(ApiKeyBulkForm $form, array $body) => $form
		->execute($store,FormInput::read(['CONTENT_TYPE'=>'application/json'],$form->schema(),json_encode($body)),$authorize);
	$reject = static function(callable $run,int $status): void {
		try { $run(); } catch (FormError $error) { bulkCheck($error->status===$status,"Unexpected refusal {$error->status}: {$error->getMessage()}"); return; }
		throw new RuntimeException('Expected a refusal.');
	};
	$reject(fn()=>$submit($delete,['keys'=>$wire,'confirmation'=>'revoke']),422);
	$reject(fn()=>$submit($delete,['keys'=>[],'confirmation'=>'delete']),422);
	$reject(fn()=>$submit($delete,['keys'=>['not-a-key'],'confirmation'=>'delete']),422);
	$reject(fn()=>$submit($delete,['keys'=>[str_repeat('g',12).':'.str_repeat('0',64)],'confirmation'=>'delete']),422);
	$reject(fn()=>$submit($delete,['keys'=>[substr($wire[0],0,12).':'.str_repeat('0',64)],'confirmation'=>'delete']),409);
	$reject(fn()=>$delete->execute($store,['keys'=>$wire,'confirmation'=>'delete'],static fn()=>throw new FormError(403,'forbidden','No.')),403);
	bulkCheck((int)(new DOMXPath($store->document()))->evaluate('count(/freesense/restapi/apitoken)')===30,'Refusals deleted nothing.');
	$receipt = $submit($delete,['keys'=>$wire,'confirmation'=>'delete']);
	bulkCheck($receipt===['deleted'=>3,'current'=>false] && (int)(new DOMXPath($store->document()))
		->evaluate('count(/freesense/restapi/apitoken)')===27,'The command deletes through the store.');
	$revoke = new ApiKeyBulkForm(true,ApiKeyBulkForm::REVOKE);
	$view = (new ApiKeyInventory($store->document(),ApiIdentity::authenticate($store->document(),$headers3[1],time()),true))->read(1,time());
	$rv = array_map(static fn(array $k): string => $k['id'].':'.$k['revision'],array_slice($view['keys'],1,2));
	bulkCheck($submit($revoke,['keys'=>$rv,'confirmation'=>'revoke'])===['revoked'=>2,'current'=>false],'The command revokes through the store.');
	$reject(fn()=>$submit($revoke,['keys'=>$rv,'confirmation'=>'revoke']),409);
} finally {
	foreach (glob($dir.'/{,.}*',GLOB_BRACE) ?: [] as $file) is_file($file) && unlink($file);
	rmdir($dir);
}
echo "API key search and filters, details, atomic bulk revoke and delete, personal bounds and command wire format passed.\n";
