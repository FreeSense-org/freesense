<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\{ApiIdentity,ApiKeyInventory,ApiPermission,PersonalApiKeys};
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Http\Accounts\ApiKeyForm;
use FreeSense\Http\{FormError, FormInput};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function checkInventory(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); }

$doc = ConfigurationDocument::parse('<freesense format="2.0"><system>
	<user><name>lead</name><uid>42</uid><priv>page-system-restapi-keys</priv></user>
	<group><scope>local</scope><name>key-operators</name><member>42</member><priv>page-system-restapi</priv></group>
	<user><name>other</name><uid>43</uid><priv>page-system-restapi-keys</priv><priv>api-users-write</priv></user>
	<user><name>machine</name><managed>test</managed><priv>page-system-restapi-keys</priv></user>
	<user><name>disabled</name><disabled/></user>
	</system><restapi><enable/></restapi></freesense>');
$api = $doc->getElementsByTagName('restapi')->item(0);
$headers = $private = [];
$roles = [1=>'lead',2=>'other',3=>'machine',4=>'lead',5=>'lead',6=>'lead',7=>'disabled',8=>'lead',9=>'lead'];
for ($i=1; $i<=26; $i++) {
	$key = $api->appendChild($doc->createElement('apitoken'));
	$id = sprintf('%012x',$i);
	$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
	$digest = hash('sha256',$secret);
	$headers[$i] = 'Bearer fsk_'.$id.'_'.$secret;
	array_push($private,$secret,$digest);
	foreach (['username'=>$roles[$i] ?? 'other','id'=>$id,'descr'=>$headers[$i],'hash'=>$digest] as $field=>$value) $key->appendChild($doc->createElement($field,$value));
	if ($i===1 || $i===2 || $i===6 || $i===9) $key->appendChild($doc->createElement('scopes','users:write'));
	if ($i===4) $key->appendChild($doc->createElement('scopes','users:read'));
	if ($i===5) $key->appendChild($doc->createElement('scopes','status:read'));
	if ($i===6) $key->appendChild($doc->createElement('managed','lab'));
	if ($i===9) $key->appendChild($doc->createElement('readonly'));
}
$now = time();
$actor = static fn(int $i) => ApiIdentity::authenticate($doc,$headers[$i],$now);
$admin = $actor(1); $ordinary = $actor(2); $limited = $actor(4);
$all = new ApiKeyInventory($doc,$admin,true);
$mine = new ApiKeyInventory($doc,$ordinary,false);
checkInventory($admin->allows(ApiPermission::RevokeApiKey) && $actor(8)->allows(ApiPermission::RevokeApiKey),'Exact page/group gate or unscoped key failed.');
checkInventory(!$ordinary->allows(ApiPermission::AllApiKeys) && !$ordinary->allows(ApiPermission::RevokeApiKey),'An area-only grant gained administrator access.');
checkInventory(!$actor(5)->allows(ApiPermission::AllApiKeys) && !$actor(6)->allows(ApiPermission::AllApiKeys),'A scoped or managed credential gained the global catalog.');
checkInventory($limited->allows(ApiPermission::AllApiKeys) && !$limited->allows(ApiPermission::RevokeApiKey)
	&& !$actor(9)->allows(ApiPermission::RevokeApiKey),'Read-only ceilings failed.');
$first = $all->read(1,$now); $last = $all->read(2,$now); $own = $mine->read(1,$now);
checkInventory($first['total']===24 && count($first['keys'])===20 && count($last['keys'])===4 && $own['total']===18,'Paging or machine exclusion failed.');
$keys = array_column($first['keys'],null,'id');
$second = $keys['000000000002']; $id = $second['id'];
checkInventory($second['owner']==='other' && $keys['000000000007']['state']==='unavailable'
	&& !array_key_exists('owner',$own['keys'][0]) && !isset($keys['000000000003']) && !isset($keys['000000000006']),'Incorrect ownership projection.');
checkInventory(!isset((new ApiKeyInventory($doc,$limited,true))->read(1,$now)['keys'][0]['revision']),'Read-only actor received a mutation approval.');
$wire = json_encode([$first,$last,$own]);
foreach ([...$private,'fsk_','users:write','machine'] as $value) checkInventory(!str_contains($wire,$value),'Private material appeared in public projections.');
$expectConflict = static function(callable $operation): void {
	try { $operation(); throw new RuntimeException('Unexpected revocation success.'); } catch (DomainException) {}
};
$expectConflict(fn()=>$mine->revoke($id,$second['revision'],$now));
$expectConflict(fn()=>$mine->revoke('000000000001',$keys['000000000001']['revision'],$now));
$expectConflict(fn()=>$all->revoke('000000000003',$second['revision'],$now));
$expectConflict(fn()=>$all->revoke('000000000006',$second['revision'],$now));
$node = $doc->getElementsByTagName('apitoken')->item(1);
$node->getElementsByTagName('hash')->item(0)->textContent = hash('sha256',random_bytes(32));
$expectConflict(fn()=>$all->revoke($id,$second['revision'],$now));
$revision = $all->read(1,$now)['keys'][1]['revision'];
$doc->getElementsByTagName('uid')->item(1)->textContent = '47';
$expectConflict(fn()=>$all->revoke($id,$revision,$now));
$mineRevision = $all->read(1,$now)['keys'][0]['revision'];
$bind = $admin->credentialBinding();
checkInventory($all->revoke('000000000001',$mineRevision,$now)===['revoked'=>'000000000001','current'=>true],'Revocation receipt changed.');
checkInventory($actor(1)===null && ApiIdentity::resume($doc,$bind,$now)===null && $actor(4)!==null,'Scoped revocation failed to invalidate its target.');
$still = (new ApiKeyInventory($doc,$limited,true))->read(1,$now);
checkInventory($still['total']===24 && $still['keys'][0]['state']==='revoked' && !isset($still['keys'][0]['revision']),'Revocation removed a row or permitted re-enabling it.');
$personal = (new PersonalApiKeys($doc,$limited))->read($now);
checkInventory($personal['keys'][0]['state']==='revoked','Account Security lost the retained record.');
$schema = (new ApiKeyForm(true))->schema();
foreach (['not-a-key-id','0000000000001','abcde12345!?'] as $bad) {
	try { FormInput::read(['CONTENT_TYPE'=>'application/json'],$schema,json_encode(['id'=>$bad,'revision'=>$revision,'confirmation'=>'revoke']));
		throw new RuntimeException('Invalid key ID passed.'); }
	catch (FormError $error) { checkInventory($error->status===422,'Wrong key format refusal.'); }
}
echo "System REST API inventories, exact grants, page bounds, private projections, target and owner revision conflicts, retained revocation and live reauthentication passed.\n";
