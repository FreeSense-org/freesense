<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\{ApiIdentity,ApiPermission,PersonalKeyIssuer};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Accounts\CreatePersonalKeyForm;
use FreeSense\Http\{FormError, FormInput};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function issueCheck(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); }

function issueThroughForm(ConfigurationStore $store,string $header,array $body): array {
	$form = new CreatePersonalKeyForm();
	$fields = FormInput::read(['CONTENT_TYPE'=>'application/json'],$form->schema(),json_encode($body,JSON_THROW_ON_ERROR));
	return $form->execute($store,$fields,static function(DOMDocument $doc) use($form,$header): ApiIdentity {
		$actor = ApiIdentity::authenticate($doc,$header,time());
		if (!$actor?->allows($form->permission())) throw new FormError(403,'forbidden','Access changed.');
		return $actor;
	});
}

if (($argv[1] ?? '')==='race') {
	$job=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR);
	try { issueThroughForm(new ConfigurationStore($argv[2]),$job['header'],$job['body']); echo '200'; }
	catch (FormError $error) { echo $error->status; }
	exit;
}

$dir = realpath(sys_get_temp_dir()).'/fs-issue-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$now = time(); $limit = $now+3*86400;
	$doc = new DOMDocument();
	$doc->loadXML('<freesense format="2.0"><system><user><name>owner</name><uid>51</uid><priv>page-system-restapi-keys</priv><priv>page-status-interfaces</priv></user>
		<user><name>another</name><uid>52</uid><priv>page-system-restapi-keys</priv></user>
		<user><name>external</name><priv>page-system-restapi-keys</priv></user></system><restapi><enable/></restapi></freesense>');
	$path = new DOMXPath($doc);
	$headers = [];
	foreach (['full','scoped','readonly','managed','data','other','external'] as $n=>$kind) {
		$id = sprintf('%012x',$n+1); $secret = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$headers[$kind] = 'Bearer fsk_'.$id.'_'.$secret;
		$key = $path->query('/freesense/restapi')->item(0)->appendChild($doc->createElement('apitoken'));
		$fields = ['id'=>$id,'username'=>match($kind){'other'=>'another','external'=>'external',default=>'owner'},'hash'=>hash('sha256',$secret)];
		if ($kind==='scoped') $fields += ['scopes'=>'users:write status:read','expires'=>(string)$limit];
		if ($kind==='data') $fields['scopes']='status:read';
		if ($kind==='readonly') $fields['readonly']='';
		if ($kind==='managed') $fields['managed']='lab';
		foreach ($fields as $name=>$text) $key->appendChild($doc->createElement($name,$text));
	}
	$store->save($doc->saveXML());
	$auth = static fn(DOMDocument $doc,string $header)=>ApiIdentity::authenticate($doc,$header,time());
	$draft = static function(string $who) use($store,$auth,$headers): array {
		$doc = $store->document();
		return (new PersonalKeyIssuer($doc,$auth($doc,$headers[$who])))->draft();
	};
	$write = static fn(string $who,array $body):array => issueThroughForm($store,$headers[$who],$body);
	$reject = static function(string $who,array $body,int $status) use($write): void {
		try { $write($who,$body); throw new RuntimeException('An invalid issuance passed.'); }
		catch (FormError $error) { issueCheck($error->status===$status,'Unexpected issuance response.'); }
	};
	$body=['description'=>'Lab & metrics','readonly'=>false,'scopeMode'=>'limited','scopes'=>['status:read'],'revision'=>$draft('scoped')['revision']];
	foreach (['readonly','managed','data','external'] as $who) $reject($who,$body,403);
	$reject('other',$body,409);
	foreach ([['scopes'=>[]],['scopeMode'=>'full','scopes'=>[]],['scopes'=>['status:write']],['scopes'=>['firewall.rules:read']],
		['scopes'=>['unsupported:read']],['expiresDays'=>4],['expiresDays'=>0],['expiresDays'=>3651],['owner'=>'another'],
		['description'=>str_repeat('a',121)],['description'=>$headers['other']]] as $changes) $reject('scoped',$changes+$body,422);
	$receipt = $write('scoped',$body);
	$issued = 'Bearer '.$receipt['token'];
	$after = $store->document();
	$row = (new DOMXPath($after))->query('/freesense/restapi/apitoken[id='.DOMXPath::quote($receipt['id']).']')->item(0);
	$suffix = substr($receipt['token'],17);
	issueCheck($row->getElementsByTagName('hash')->item(0)->textContent===hash('sha256',$suffix) && strlen($suffix)===43,'Stored verifier did not match the issued key.');
	issueCheck(!str_contains($after->saveXML(),$suffix) && $row->getElementsByTagName('descr')->item(0)->textContent==='Lab & metrics','Plaintext persisted or description changed.');
	$child=$auth($after,$issued);
	issueCheck($child?->username==='owner' && $child->expires===$limit && $child->allows(ApiPermission::Interfaces)
		&& !$child->allows(ApiPermission::CreateOwnApiKey),'Child lifetime, owner or scope changed.');
	issueCheck($auth($after,'Bearer fsk_'.$receipt['id'].'_'.substr($headers['scoped'],-43))===null && $auth($after,$headers['scoped'])!==null,
		'New and previous verifiers were not isolated.');
	$reject('scoped',$body,409);
	$full=['revision'=>$draft('full')['revision'],'description'=>'Standalone integration','readonly'=>true,'scopeMode'=>'full','scopes'=>[]];
	$issuedReadOnly = $write('full',$full);
	$ro=$auth($store->document(),'Bearer '.$issuedReadOnly['token']);
	issueCheck($ro->expires===null && $ro->allows(ApiPermission::Interfaces) && !$ro->allows(ApiPermission::RevokeOwnApiKeys)
		&& !$ro->allows(ApiPermission::CreateOwnApiKey),'Unrestricted scope or read-only default lifetime failed.');
	$store->editDocument(static function(DOMDocument $doc):void {
		$path=new DOMXPath($doc); $api=$path->query('/freesense/restapi')->item(0);
		for ($n=(int)$path->evaluate('count(apitoken[username="owner"])',$api);$n<19;$n++) {
			$key=$api->appendChild($doc->createElement('apitoken'));
			foreach (['id'=>sprintf('%012x',100+$n),'username'=>'owner','revoked'=>'1'] as $field=>$value) $key->appendChild($doc->createElement($field,$value));
		}
	});
	// Race for the last free slot. Only status codes cross the child stdout boundary.
	$approval=['revision'=>$draft('full')['revision']]+$full;
	$children=[];
	for ($n=0;$n<2;$n++) {
		$proc=proc_open([PHP_BINARY,__FILE__,'race',$dir],[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],$pipes);
		$children[]=[$proc,$pipes];
	}
	foreach ($children as [$proc,$pipes]) {
		fwrite($pipes[0],json_encode(['header'=>$headers['full'],'body'=>$approval],JSON_THROW_ON_ERROR)); fclose($pipes[0]);
	}
	$results=[];
	foreach ($children as [$proc,$pipes]) {
		$results[]=stream_get_contents($pipes[1]); fclose($pipes[1]); issueCheck(proc_close($proc)===0,'A racing issuer failed.');
	}
	sort($results);
	issueCheck($results===['200','409'],'Competing requests issued multiple or zero keys.');
	issueCheck($draft('full')['atLimit'],'Retained revoked records were not counted.');
	$reject('full',['revision'=>$draft('full')['revision']]+$full,409);
	$oldApproval=['revision'=>$draft('full')['revision']]+$full;
	$store->editDocument(static function(DOMDocument $doc):void {
		(new DOMXPath($doc))->query('/freesense/restapi/apitoken[id="000000000001"]/hash')->item(0)->textContent=hash('sha256',random_bytes(32));
	});
	$reject('full',$oldApproval,403);
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS)) as $file) {
		issueCheck(!str_contains(file_get_contents($file->getPathname()),$suffix),'One-time plaintext appeared in persisted state.');
	}
	echo "Personal creation verified fresh independent verifiers, owner and scope attenuation, expiry, read-only ceilings, replay refusal, cap and confidential storage.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		if ($file->isDir()) rmdir($file->getPathname()); else unlink($file->getPathname());
	}
	rmdir($dir);
}
