<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\{ApiIdentity,ApiPermission};
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\Http\Accounts\AppearanceForm;
use FreeSense\Http\{FormError, FormInput};
use FreeSense\Web\{AccountAppearance,DashboardLayout};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

function appearanceCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
function appearanceIdentity(DOMDocument $doc, string $id='000000000001'): ApiIdentity {
	return ApiIdentity::authenticate($doc,'Bearer fsk_'.$id.'_'.str_repeat('A',43),time()) ?? throw new RuntimeException('Fixture owner unavailable.');
}
function appearanceSave(ConfigurationStore $store, array $updates): array {
	$form = new AppearanceForm();
	$wire = FormInput::read(['CONTENT_TYPE'=>'application/json'],$form->schema(),json_encode($updates,JSON_THROW_ON_ERROR));
	return $form->execute($store,$wire,static function(DOMDocument $doc) use ($form): ApiIdentity {
		$user = appearanceIdentity($doc);
		if (!$user->allows($form->permission())) throw new FormError(403,'forbidden','Access changed.');
		return $user;
	});
}
if (($argv[1] ?? '') === 'race') {
	try {
		appearanceSave(new ConfigurationStore($argv[2]),['revision'=>$argv[3],'accent'=>$argv[4]]);
		echo 'saved';
	} catch (FormError $error) { echo $error->status; }
	exit;
}

$dir=realpath(sys_get_temp_dir()).'/fs-appearance-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store=new ConfigurationStore($dir);
	$xml='<freesense format="2.0"><system>';
	foreach ([['first',64],['second',65]] as [$name,$uid]) {
		$xml.="<user><name>$name</name><uid>$uid</uid><priv>page-system-restapi-keys</priv><priv>page-dashboard-all</priv></user>";
	}
	$xml.='</system><restapi><enable/>';
	foreach (['000000000001'=>'first','000000000002'=>'second','000000000003'=>'first'] as $id=>$name) {
		$xml.="<apitoken><id>$id</id><username>$name</username><hash>".hash('sha256',str_repeat('A',43))."</hash><scopes>status:read</scopes></apitoken>";
	}
	$xml.='</restapi></freesense>';
	$store->save($xml);
	$doc=$store->document();
	$user=appearanceIdentity($doc);
	$mine=new AccountAppearance($dir,$user);
	$other=new AccountAppearance($dir,appearanceIdentity($doc,'000000000002'));
	$dashboard=new DashboardLayout($dir,$user);
	$layout=$dashboard->read();
	$initial=$mine->read();
	appearanceCheck(array_diff_key($initial,['revision'=>true])===AccountAppearance::DEFAULTS &&
		AccountAppearance::DEFAULTS===['mode'=>'dark','accent'=>'','density'=>'comfortable','nav'=>'top','topnav'=>'scroll','menu_icons'=>'',
			'page_width'=>'','hostname_menu'=>'','language'=>'','start_page'=>'/','live'=>'on','browser_title'=>'system',
			'interface_order'=>'assigned','log_filters'=>'collapsed'],
		'Pinned appearance defaults changed.');
	appearanceCheck($initial['revision']!==$other->read()['revision'] && $layout['revision']!==$initial['revision']
		&& glob("$dir/profile-*")===[],'Reading initialized preference files or leaked an owner revision.');
	appearanceCheck(appearanceSave($store,['revision'=>$initial['revision']])===$initial && glob("$dir/profile-*")===[],'No-op update wrote personal state.');
	$saved=appearanceSave($store,['revision'=>$initial['revision'],'nav'=>'side','mode'=>'dark','topnav'=>'fixed',
		'menu_icons'=>'icons','accent'=>'amber','density'=>'compact','page_width'=>'wide','live'=>'off','hostname_menu'=>'fqdn','language'=>'de_DE']);
	$file="$dir/profile-{$user->preferenceOwner}.json";
	$schema=(new AppearanceForm())->schema();
	foreach ($schema['choiceLabels'] as $name=>$labels) {
		appearanceCheck($schema['fields'][$name]['choices']===array_keys($labels),'Client and server choices diverged.');
		foreach ($labels as $value=>$label) {
			$wire=FormInput::read(['CONTENT_TYPE'=>'application/json'],$schema,json_encode(['revision'=>$saved['revision'],$name=>$value]));
			appearanceCheck($wire[$name]===$value && $label!=='','A displayed appearance choice failed the common schema.');
		}
	}
	appearanceCheck($saved['revision']!==$initial['revision'] && $saved['nav']==='side' && (fileperms($file)&0777)===0600,'Appearance did not persist privately.');
	appearanceCheck((new AccountAppearance($dir,appearanceIdentity($doc,'000000000003')))->read()===$saved
		&& $saved['live']==='off' && $other->read()['live']==='on' && $other->read()['mode']==='dark'
		&& $saved['hostname_menu']==='fqdn' && $other->read()['hostname_menu']===''
		&& $saved['language']==='de_DE' && $other->read()['language']==='','Per-account preference owner changed.');
	foreach ([''=>'en_US','<language>de_DE</language>'=>'de_DE','<language>unsupported</language>'=>'en_US',
		'<language>de_DE</language><language>en_US</language>'=>'en_US','<language><x>de_DE</x></language>'=>'en_US'] as $stored=>$expected) {
		$language = new DOMDocument();
		$language->loadXML('<freesense><system>'.$stored.'</system></freesense>');
		appearanceCheck(AccountAppearance::systemLanguage($language)===$expected,'Unexpected system language fallback.');
	}
	$next=appearanceSave($store,['revision'=>$saved['revision'],'nav'=>'top','accent'=>'']);
	appearanceCheck($next['menu_icons']==='icons' && $next['topnav']==='fixed' && $next['density']==='compact' && $next['accent']==='',
		'Switching back to the top bar lost remembered settings or could not restore the default accent.');
	$before=file_get_contents($file);
	foreach ([['hostname_menu'=>'custom'],['hostname_menu'=>true],['live'=>'pause'],['live'=>false],['nav'=>null],['nav'=>'sidebar'],['mode'=>'DARK'],
		['topnav'=>1],['accent'=>'#fff'],['menu_icons'=>['icons']],
		['page_width'=>'../wide'],['language'=>'de-DE'],['language'=>'../de'],['language'=>null],['preferenceOwner'=>$user->preferenceOwner],
		['start_page'=>'/firewall'],['start_page'=>'//example.invalid'],['start_page'=>'/status/gateways?x=1']] as $bad) {
		try {
			appearanceSave($store,['revision'=>$next['revision']]+$bad);
			throw new LogicException('Invalid or unknown appearance value was accepted.');
		} catch (FormError $error) { appearanceCheck($error->status===422,'Wrong invalid field status.'); }
	}
	try { appearanceSave($store,['revision'=>$saved['revision'],'density'=>'comfortable']); throw new LogicException('Stale preference update passed.'); }
	catch (FormError $error) { appearanceCheck($error->status===409,'Wrong conflict response.'); }
	appearanceCheck(file_get_contents($file)===$before && $dashboard->read()===$layout && $store->read()===$xml,'Rejected or personal changes modified unrelated state.');
	$expanded = clone $doc;
	$expanded->getElementsByTagName('user')->item(0)->appendChild($expanded->createElement('priv','page-status-interfaces'));
	$wide = new AccountAppearance($dir,appearanceIdentity($expanded));
	$authorized = $wide->change($next['revision'],['start_page'=>'/interfaces']);
	appearanceCheck($authorized['start_page']==='/interfaces' && $mine->read()['start_page']==='/' &&
		$other->read()['start_page']==='/', 'Restricted credential or unrelated owner inherited a page.');
	$partial = $mine->change($mine->read()['revision'],['page_width'=>'full']);
	appearanceCheck($partial['start_page']==='/' && $wide->read()['start_page']==='/interfaces','Scoped partial update erased the saved start page.');
	$next = $wide->change($partial['revision'],['start_page'=>'/','page_width'=>'wide']);
	$dashboard->change($layout['revision'],[['id'=>str_repeat('b',32),'type'=>'quick-actions','size'=>'sm','collapsed'=>false]]);
	appearanceCheck($mine->read()===$next,'Dashboard customization overwrote appearance.');

	$children=[];
	foreach (['teal','violet'] as $accent) {
		$proc=proc_open([PHP_BINARY,__FILE__,'race',$dir,$next['revision'],$accent],
			[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],$pipes);
		$children[]=[$proc,$pipes[1]];
	}
	$results=[];
	foreach ($children as [$proc,$output]) {
		$results[]=stream_get_contents($output); fclose($output);
		appearanceCheck(proc_close($proc)===0,'Concurrent preference writer failed.');
	}
	sort($results);
	appearanceCheck($results===['409','saved'] && in_array($mine->read()['accent'],['teal','violet'],true),'Competing saves overwrote each other.');
	$uid=$doc->getElementsByTagName('uid')->item(0); $uid->textContent='99';
	appearanceCheck((new AccountAppearance($dir,appearanceIdentity($doc)))->read()['nav']==='top'
		&& (new AccountAppearance($dir,appearanceIdentity($doc)))->read()['mode']==='dark','A replacement UID inherited a previous owner preference.');
	$doc=$store->document();
	$doc->getElementsByTagName('apitoken')->item(0)->appendChild($doc->createElement('readonly'));
	appearanceCheck(!appearanceIdentity($doc)->allows(ApiPermission::EditOwnAppearance),'A read-only token can edit personal appearance.');
	$doc=$store->document();
	$doc->getElementsByTagName('user')->item(0)->appendChild($doc->createElement('priv','user-config-readonly'));
	$store->save($doc->saveXML());
	try { appearanceSave($store,['revision'=>$mine->read()['revision'],'mode'=>'light']); throw new LogicException('Revoked write grant reached storage.'); }
	catch (FormError $error) { appearanceCheck($error->status===403,'Wrong reauthentication failure.'); }

	foreach (['[]','{"mode":"unexpected"}','{"nav":"top","nav":"side"}','{"foreign":true}'] as $corrupt) {
		PrivateFile::replace($file,$corrupt);
		try { $mine->read(); throw new LogicException('Invalid saved preferences silently adopted.'); }
		catch (RuntimeException) {}
		appearanceCheck(file_get_contents($file)===$corrupt,'Read overwrote a corrupt preference file.');
	}
	PrivateFile::replace($file,'{}');
	chmod($file,0664);
	try { $mine->read(); throw new LogicException('Publicly readable appearance file accepted.'); }
	catch (RuntimeException) {}
	chmod($file,0600);
	chmod($dir,0777);
	clearstatcache();
	try { $mine->read(); throw new LogicException('A writable preference directory was accepted.'); }
	catch (RuntimeException) {}
	chmod($dir,0700);
	echo "Account appearance verified original defaults, both menus, partial and concurrent writes, protected owners, read-only grants, bounded schema, private file and Dashboard/config isolation.\n";
} finally {
	foreach (glob($dir.'/*') as $file) if (is_file($file)||is_link($file)) unlink($file);
	rmdir($dir);
}

