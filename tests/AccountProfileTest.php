<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{FormError, FormInput};
use FreeSense\Http\Accounts\ProfileForm;
use FreeSense\Web\AccountProfile;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

function profileCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function profileOwner(DOMDocument $doc, string $id='000000000001'): ApiIdentity {
	return ApiIdentity::authenticate($doc,'Bearer fsk_'.$id.'_'.str_repeat('A',43),time()) ?? throw new RuntimeException('Missing fixture identity.');
}
function profileUpdate(ConfigurationStore $store,array $body,string $id='000000000001'): array {
	$form = new ProfileForm();
	$wire = FormInput::read(['CONTENT_TYPE'=>'application/json'],$form->schema(),json_encode($body,JSON_THROW_ON_ERROR));
	return $form->execute($store,$wire,static function(DOMDocument $doc) use ($id,$form): ApiIdentity {
		$user = profileOwner($doc,$id);
		if (!$user->allows($form->permission())) throw new FormError(403,'forbidden','Access changed.');
		return $user;
	});
}
$dir = realpath(sys_get_temp_dir()).'/fs-profile-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$xml = '<freesense format="2.0"><system>';
	foreach (['one'=>91,'two'=>92,'directory'=>null] as $name=>$uid) {
		$xml .= '<user><name>'.$name.'</name>'.($uid===null?'':"<uid>$uid</uid>").'<priv>page-system-restapi-keys</priv><other>keep</other></user>';
	}
	$xml .= '<hostname>edge</hostname><domain>lan.example.test</domain><group><name>admins</name><member>91</member></group><group><name>ops</name><member>91</member><member>92</member></group></system><restapi><enable/>';
	foreach (['000000000001'=>'one','000000000002'=>'two','000000000003'=>'directory','000000000004'=>'one'] as $id=>$name) {
		$xml .= '<apitoken><id>'.$id.'</id><username>'.$name.'</username><hash>'.hash('sha256',str_repeat('A',43)).'</hash><scopes>status:read</scopes>'
			.($id==='000000000004'?'<readonly/>':'').'</apitoken>';
	}
	$xml .= '</restapi></freesense>';
	$store->save($xml);
	$read = static function(string $id='000000000001') use ($store): array {
		$doc = $store->document();
		return (new AccountProfile($doc,profileOwner($doc,$id)))->read();
	};
	$old = $read(); $neighbor = $read('000000000002'); $remote = $read('000000000003');
	profileCheck($old['hostname']==='edge' && $old['fqdn']==='edge.lan.example.test' && $old['groups']===['admins','ops'] && $neighbor['groups']===['ops']
		&& $remote['groups']===[],'The Account header facts (host, FQDN, groups) are wrong.');
	profileCheck($old['local'] && !$remote['local'] && $old['revision']!==$neighbor['revision'],'Owner boundary or revision missing.');
	profileCheck(profileUpdate($store,['revision'=>$old['revision']])===$old && $store->read()===$xml,'No-op modified XML.');
	$updated = profileUpdate($store,['revision'=>$old['revision'],'name'=>'  Rénée & Lee  ','email'=>'operator+lab@example.test']);
	profileCheck($updated['name']==='Rénée & Lee' && $updated['email']==='operator+lab@example.test' && $updated['revision']!==$old['revision'],'Profile did not commit.');
	profileCheck($read()['name']==='Rénée & Lee' && substr_count($store->read(),'<other>keep</other>')===3 && $read('000000000002')===$neighbor,
		'Round trip or unrelated fields changed.');
	$before = $store->read();
	foreach ([
		[['revision'=>$old['revision'],'name'=>'old'],'000000000001',409],[['revision'=>$neighbor['revision'],'email'=>''],'000000000001',409],
		[['revision'=>$remote['revision'],'email'=>''],'000000000003',409],[['revision'=>$updated['revision'],'name'=>'new'],'000000000004',403],
		[['revision'=>$updated['revision'],'username'=>'two'],'000000000001',422],[['revision'=>$updated['revision'],'name'=>"line\nbreak"],'000000000001',422],
		[['revision'=>$updated['revision'],'name'=>str_repeat('ž',65)],'000000000001',422],[['revision'=>$updated['revision'],'email'=>'x@elsewhere'],'000000000001',422],
	] as [$body,$id,$status]) {
		try { profileUpdate($store,$body,$id); throw new LogicException('Rejected edit committed.'); }
		catch (FormError $error) { profileCheck($error->status===$status,'Unexpected rejection for an invalid edit.'); }
	}
	profileCheck($store->read()===$before,'A failed request changed the profile.');
	$next = profileUpdate($store,['revision'=>$updated['revision'],'email'=>'']);
	profileCheck($next['name']===$updated['name'] && !str_contains($store->read(),'<email>'),'Clearing email disturbed the display name or left stored address.');
	$replacement = str_replace('<uid>91</uid>','<uid>98</uid>',$store->read());
	$store->save($replacement);
	profileCheck($read()['revision']!==$next['revision'],'A replacement UID inherited the prior profile revision.');
	echo "Account Profile verified authenticated owner and UID, revisions, atomic partial XML edits, clearing email, Unicode fields and readonly or managed accounts.\n";
} finally {
	foreach (glob($dir.'/*') as $file) if (is_file($file)||is_link($file)) unlink($file);
	rmdir($dir);
}
