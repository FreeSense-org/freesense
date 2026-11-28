<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\{ApiIdentity,ApiPermission,PersonalApiKeys};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{FormError, FormInput};
use FreeSense\Http\Accounts\PersonalApiKeysForm;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function keyCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
function keyChild(DOMElement $parent, string $name, string $value=''): DOMElement {
	$node = $parent->appendChild($parent->ownerDocument->createElement($name));
	$node->textContent = $value;
	return $node;
}
function revokePersonal(ConfigurationStore $store, string $header, array $body): array {
	$form = new PersonalApiKeysForm();
	$values = FormInput::read(['CONTENT_TYPE'=>'application/json'],$form->schema(),json_encode($body,JSON_THROW_ON_ERROR));
	return $form->execute($store,$values,static function(DOMDocument $doc) use($header,$form): ApiIdentity {
		$user = ApiIdentity::authenticate($doc,$header,time());
		if (!$user?->allows($form->permission())) throw new FormError(403,'forbidden','Access changed.');
		return $user;
	});
}
if (($argv[1] ?? '') === 'concurrent') {
	$job = json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR);
	try { echo json_encode(revokePersonal(new ConfigurationStore($argv[2]),$job['header'],$job['body']),JSON_THROW_ON_ERROR); }
	catch (FormError $error) { echo $error->status; }
	exit;
}

$dir = realpath(sys_get_temp_dir()).'/fs-own-keys-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$doc = new DOMDocument();
	$doc->loadXML('<freesense format="2.0"><system/><restapi><enable/></restapi></freesense>');
	foreach (['first','second'] as $i=>$name) {
		$user = keyChild($doc->getElementsByTagName('system')->item(0),'user');
		keyChild($user,'name',$name); keyChild($user,'uid',(string)($i+41)); keyChild($user,'priv','page-system-restapi-keys');
	}
	$headers = $forbidden = [];
	$api = $doc->getElementsByTagName('restapi')->item(0);
	foreach (range(1,26) as $i) {
		$secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$id = sprintf('%012x',$i);
		$headers[$i] = 'Bearer fsk_'.$id.'_'.$secret;
		$verifier = hash('sha256',$secret);
		array_push($forbidden,$verifier,$secret);
		$key = keyChild($api,'apitoken');
		foreach (['id'=>$id,'hash'=>$verifier,'username'=>$i===25 ? 'second' : 'first',
			'descr'=>$headers[$i],'scopes'=>'status:read','created'=>'1700000000'] as $field=>$value) keyChild($key,$field,$value);
		if ($i === 2) keyChild($key,'readonly');
		if ($i === 3) keyChild($key,'expires','100');
		if ($i === 4) keyChild($key,'revoked','100');
		if ($i === 26) keyChild($key,'managed','fixture');
	}
	$store->save($doc->saveXML());
	$identity = static fn(DOMDocument $doc,int $i) => ApiIdentity::authenticate($doc,$headers[$i],time());
	$read = static function(int $i) use($store,$identity): array {
		$doc = $store->document();
		return (new PersonalApiKeys($doc,$identity($doc,$i)))->read(time());
	};
	$write = static fn(int $i,array $body): array => revokePersonal($store,$headers[$i],$body);
	$mine = $read(1); $other = $read(25); $protected = $identity($doc,26);
	keyCheck(count($mine['keys'])===20 && $mine['total']===24 && $other['total']===1,'Own inventory bound or ownership failed.');
	keyCheck($mine['keys'][0]['current'] && !$mine['keys'][1]['current'] && $mine['keys'][1]['readonly']
		&& $mine['keys'][2]['state']==='expired' && $mine['keys'][3]['state']==='revoked','Public key metadata differs.');
	keyCheck($mine['revision']!==$other['revision'] && $read(2)['revision']===$mine['revision'],'A revision lost its owner boundary.');
	keyCheck(!$protected->allows(ApiPermission::OwnApiKeys) && !$protected->allows(ApiPermission::RevokeOwnApiKeys),'Managed key got a personal key grant.');
	$wire = json_encode($mine,JSON_THROW_ON_ERROR);
	foreach (array_merge($forbidden,['fsk_','status:read','username','hash','descr']) as $value) keyCheck(!str_contains($wire,$value),'Inventory exposed private key material.');
	$confirm = ['revision'=>$mine['revision'],'confirmation'=>'revoke-all'];
	foreach ([[2,$confirm,403],[25,$confirm,409],[1,$confirm+['username'=>'second'],422],[1,['revision'=>$mine['revision']],422],
		[1,['revision'=>$mine['revision'],'confirmation'=>'no'],422]] as [$i,$request,$status]) {
		try { $write($i,$request); throw new LogicException('A denied or incomplete revocation was accepted.'); }
		catch (FormError $error) { keyCheck($error->status===$status,'Revocation returned an unexpected status.'); }
	}
	$store->editDocument(static function(DOMDocument $doc): void {
		$doc->getElementsByTagName('apitoken')->item(5)->getElementsByTagName('hash')->item(0)->textContent = hash('sha256',random_bytes(32));
	});
	$changed = $read(1);
	keyCheck($changed['keys']===$mine['keys'] && $changed['revision']!==$mine['revision'],'A replacement verifier reused the previous approval.');
	try { $write(1,$confirm); throw new LogicException('Old revocation approval deleted a replacement key.'); }
	catch (FormError $error) { keyCheck($error->status===409,'Wrong revision conflict.'); }
	$binding = $identity($store->document(),1)->credentialBinding();
	$children = [];
	foreach ([1,5] as $i) {
		$proc = proc_open([PHP_BINARY,__FILE__,'concurrent',$dir],[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],$pipes);
		$children[] = [$proc,$pipes,$i];
	}
	foreach ($children as [$proc,$pipes,$i]) {
		fwrite($pipes[0],json_encode(['header'=>$headers[$i],'body'=>['revision'=>$changed['revision'],'confirmation'=>'revoke-all']],JSON_THROW_ON_ERROR));
		fclose($pipes[0]);
	}
	$receipts = [];
	foreach ($children as [$proc,$pipes]) {
		$receipts[] = stream_get_contents($pipes[1]); fclose($pipes[1]);
		keyCheck(proc_close($proc)===0,'A concurrent revocation worker failed.');
	}
	sort($receipts);
	keyCheck($receipts===['403','{"revoked":24}'] && $read(25)===$other,'Concurrent bulk revocation or other-owner isolation failed.');
	$after = $store->document();
	foreach (range(1,24) as $i) keyCheck($identity($after,$i)===null,'A revoked personal key remains usable.');
	keyCheck(ApiIdentity::resume($after,$binding,time())===null,'A revoked personal key resumed a live session.');
	keyCheck($identity($after,26)!==null && $after->getElementsByTagName('apitoken')->length===2,'Revocation removed a managed or foreign key.');
	keyChild($after->getElementsByTagName('user')->item(1),'managed','fixture');
	keyCheck(!$identity($after,25)->allows(ApiPermission::OwnApiKeys),'A managed owner obtained personal-key access.');
	echo "Personal API-key inventory, bounded metadata, verifier rotation, confirmed locked revocation, scope and managed isolation passed.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) { if ($file->isDir() && !$file->isLink()) rmdir($file->getPathname()); else unlink($file->getPathname()); }
	rmdir($dir);
}
