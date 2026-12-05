<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\{ApiIdentity,ApiPermission};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\{DashboardForm,FormError,FormInput,LanManagementRead,ManagementRoute};
use FreeSense\Web\DashboardLayout;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function dash(bool $condition,string $message): void { if (!$condition) throw new RuntimeException($message); }
$directory = sys_get_temp_dir().'/fs-dash-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$store = new ConfigurationStore($directory);
	$secret = str_repeat('A',43); $hash = hash('sha256',$secret);
	$xml = '<freesense format="2.0"><system><user><name>example</name><uid>64</uid><priv>page-dashboard-all</priv>'
		.'<priv>page-status-interfaces</priv><priv>page-status-dhcpleases</priv><priv>page-system-restapi-keys</priv></user></system>'
		.'<restapi><enable/><apitoken><id>000000000001</id><username>example</username><hash>'.$hash.'</hash><scopes>status:read</scopes></apitoken></restapi></freesense>';
	$store->save($xml);
	$header = 'Bearer fsk_000000000001_'.$secret;
	$authenticate = static fn(DOMDocument $doc)=>ApiIdentity::authenticate($doc,$header,time()) ?? throw new RuntimeException('Fixture identity unavailable.');
	$user = $authenticate($store->document());
	$layout = new DashboardLayout($directory,$user);
	$base = $layout->read();
	dash($user->allows(ApiPermission::Dashboard) && $user->allows(ApiPermission::EditOwnDashboard),'Valid dashboard owner refused.');
	dash(array_column($base['widgets'],'type') === ['interfaces']
		&& array_keys($base['catalogue']) === ['quick-actions','interfaces','traffic','dhcp-leases','interface-stats'],'Unexpected default catalogue.');
	// The 1.2 widgets without a page of their own follow their grant: this user has no log, CARP, thermal, SMART or package grant.
	foreach (['log','carp','thermal','smart','installed-packages'] as $hidden) dash(!isset($base['catalogue'][$hidden]),"The $hidden widget is offered without its grant.");
	dash(DashboardLayout::validate([['id'=>str_repeat('e',32),'type'=>'interface-stats','size'=>'lg','collapsed'=>false,'statsOrientation'=>'rows']],
		$base['catalogue'])[0]['statsOrientation'] === 'rows','The interface statistics orientation is not accepted.');
	dash(DashboardLayout::validate([['id'=>str_repeat('d',32),'type'=>'traffic','size'=>'lg','collapsed'=>false]],
		$base['catalogue'])[0]['type'] === 'traffic','The Traffic widget is not accepted.');
	foreach ([['showDown'=>true],['detail'=>'full'],['size'=>'sm']] as $extra) {
		try { DashboardLayout::validate([['id'=>str_repeat('d',32),'type'=>'traffic','size'=>'lg','collapsed'=>false,...$extra]],$base['catalogue']);
			throw new LogicException('Traffic accepted an unsupported setting.'); }
		catch (InvalidArgumentException) {}
	}
	$row = $base['widgets'][0];
	$quick = ['id'=>str_repeat('c',32),'type'=>'quick-actions','size'=>'sm','collapsed'=>false];
	$definitions = DashboardForm::Save->schema();
	$register = static fn(array $items): array => FormInput::read(['CONTENT_TYPE'=>'application/json'],$definitions,
		json_encode(['revision'=>$base['revision'],'widgets'=>$items],JSON_THROW_ON_ERROR));
	$revision = DashboardForm::Save->execute($store,$register([$quick,$row]),$authenticate)['revision'];
	dash($revision !== $base['revision'] && $store->read() === $xml,'Personal layout modified shared config or lost its revision.');
	try { DashboardForm::Reset->execute($store,['revision'=>$base['revision']],$authenticate); throw new LogicException('Accepted a stale reset.'); }
	catch (FormError $failure) { dash($failure->status === 409,'Wrong conflict response.'); }
	foreach ([[$quick,$quick], [array_replace($quick,['size'=>'full'])], [$quick + ['showDown'=>false]], array_fill(0,65,$quick)] as $bad) {
		try { DashboardLayout::validate($bad,DashboardLayout::CATALOGUE); throw new LogicException('Invalid widget layout accepted.'); }
		catch (InvalidArgumentException) {}
	}
	foreach ([['widgets'=>'malformed'],['widgets'=>[array_replace($quick,['collapsed'=>'false'])]],['widgets'=>[$quick+['settings'=>'undeclared']]]] as $bad) {
		try { FormInput::read(['CONTENT_TYPE'=>'application/json'],$definitions,json_encode($bad+['revision'=>$revision],JSON_THROW_ON_ERROR));
			throw new LogicException('Invalid form passed the central decoder.'); }
		catch (FormError $error) { dash($error->status === 422,'Wrong wire rejection.'); }
	}
	$doc=$store->document();$doc->getElementsByTagName('user')->item(0)->appendChild($doc->createElement('priv','user-config-readonly'));
	dash(!$authenticate($doc)->allows(ApiPermission::EditOwnDashboard),'Read-only user can change a personal layout.');
	$ownerChange=$store->document();$ownerChange->getElementsByTagName('uid')->item(0)->textContent='65';
	dash((new DashboardLayout($directory,$authenticate($ownerChange)))->read()===$base,'A replacement owner inherited the old layout.');
	dash((fileperms($directory.'/dashboard-'.$user->preferenceOwner.'.json')&0777)===0600,'Unsafe private layout mode.');
	foreach ([['GET',DashboardForm::PATH,403],['PUT',DashboardForm::PATH,405],['GET','/assets/shell/dashboard.js',403]] as [$method,$path,$expected]) {
		$server=['HTTPS'=>'on','SERVER_ADDR'=>'192.0.2.1','REMOTE_ADDR'=>'192.0.2.2','SERVER_PORT'=>'8443','HTTP_HOST'=>'192.0.2.1:8443','REQUEST_URI'=>$path,'REQUEST_METHOD'=>$method];
		$response=LanManagementRead::dispatch(LanManagementRead::parameters($server),null,static fn()=>throw new LogicException('Reached a protected reader.'));
		dash($response->packet()['status']===$expected,'Dashboard exposed on paired LAN.');
	}
	// Default layout: every widget once, settings spelled out, no duplicate Interfaces card.
	$defaults = DashboardLayout::defaultRows();
	$defaultTypes = array_column($defaults,'type');
	dash($defaultTypes === ['system','interfaces','gateways'] && count(array_unique(array_column($defaults,'id'))) === count($defaults),'The default layout repeats a widget.');
	dash($defaults[1] === ['id'=>'00000000000000000000000000000001','type'=>'interfaces','size'=>'lg','collapsed'=>false,'showDown'=>true,'only'=>''],
		'Default Interfaces settings are not spelled out.');
	// Per-widget refresh, size, collapse and settings are validated and stored per owner.
	$tr = ['id'=>str_repeat('e',32),'type'=>'traffic','size'=>'md','collapsed'=>true,'refresh'=>10,'iface'=>'wan','window'=>'2m'];
	dash(DashboardLayout::validate([$tr],$base['catalogue'])[0] === $tr,'A valid personal widget was changed.');
	dash(DashboardLayout::validate([['refresh'=>0]+$tr],$base['catalogue'])[0]['refresh'] === 0,'Refresh Off was refused.');
	$plain = array_diff_key($tr,['refresh'=>1,'iface'=>1,'window'=>1]);
	dash(DashboardLayout::validate([$plain],$base['catalogue'])[0] === $plain + ['iface'=>'','window'=>'5m'],'Missing settings did not take their defaults.');
	$bad = [
		'refresh'=>[['refresh'=>3],['refresh'=>'5'],['refresh'=>-1],['refresh'=>true]],
		'setting'=>[['window'=>'1h'],['window'=>1],['iface'=>'wan,lan'],['iface'=>'a b'],['iface'=>str_repeat('x',33)],['showHistory'=>true],['detail'=>'full'],['limit'=>'12']],
	];
	foreach (array_merge(...array_values($bad)) as $extra) {
		try { DashboardLayout::validate([array_replace($tr,$extra)],$base['catalogue']); throw new LogicException('Invalid widget setting accepted: '.json_encode($extra)); }
		catch (InvalidArgumentException) {}
	}
	$nic = ['id'=>str_repeat('f',32),'type'=>'interfaces','size'=>'lg','collapsed'=>false];
	dash(DashboardLayout::validate([$nic + ['only'=>'wan,lan','showDown'=>false]],$base['catalogue'])[0]['only'] === 'wan,lan','Interfaces to show was not kept.');
	foreach (['wan,wan','wan,,lan',',','wan;lan',implode(',',array_map(static fn(int $n)=>'i'.$n,range(1,17))),false] as $only) {
		try { DashboardLayout::validate([$nic + ['only'=>$only]],$base['catalogue']); throw new LogicException('Invalid interface list accepted.'); }
		catch (InvalidArgumentException) {}
	}
	// The wire schema is generated from the catalogue: refresh and every setting are registered, owned by one widget type.
	$members = DashboardForm::Save->schema()['fields']['widgets']['items']['fields'];
	dash(array_keys($members) === ['id','type','size','collapsed','refresh','detail','showDown','only','iface','window','showHistory','all','limit','logEntries','logAction','logInterface','thermalUnit','thermalWarn','thermalCritical','statsOrientation'],
		'Wire schema lacks a widget setting.');
	$stored = DashboardForm::Save->execute($store,FormInput::read(['CONTENT_TYPE'=>'application/json'],$definitions,
		json_encode(['revision'=>$revision,'widgets'=>[$tr,$nic + ['refresh'=>0,'size'=>'full','collapsed'=>true,'only'=>'lan']]],JSON_THROW_ON_ERROR)),$authenticate);
	$again = (new DashboardLayout($directory,$user))->read();
	dash($again['widgets'] === [DashboardLayout::validate([$tr],$base['catalogue'])[0],$nic + ['size'=>'full','collapsed'=>true,'refresh'=>0,'showDown'=>true,'only'=>'lan']]
		&& $again['revision'] === $stored['revision'],'Personal widget settings were not persisted per user.');
	$revision = $stored['revision'];
	foreach ([['iface'=>'wan','window'=>'bad'],['showHistory'=>false]] as $extra) {
		try { FormInput::read(['CONTENT_TYPE'=>'application/json'],$definitions,
			json_encode(['revision'=>$revision,'widgets'=>[array_replace($tr,$extra)]],JSON_THROW_ON_ERROR));
			throw new LogicException('Wire accepted a bad setting.'); }
		catch (FormError $error) { dash($error->status === 422,'Wrong wire rejection for a setting.'); }
	}
	try { DashboardForm::Save->execute($store,FormInput::read(['CONTENT_TYPE'=>'application/json'],$definitions,
		json_encode(['revision'=>$revision,'widgets'=>[array_replace($tr,['refresh'=>7])]],JSON_THROW_ON_ERROR)),$authenticate);
		throw new LogicException('An unlisted refresh interval was stored.'); }
	catch (FormError $error) { dash($error->status === 422,'Wrong rejection for an unlisted refresh interval.'); }
	dash(DashboardForm::Reset->execute($store,['revision'=>$revision],$authenticate)===$base,'Could not restore the default layout.');
	echo "Dashboard personal persistence, registered input, stale revisions, widget scope, owner isolation, read-only users and paired transport passed.\n";
} finally {
	foreach (glob($directory.'/*') as $file) if (is_file($file)) unlink($file);
	rmdir($directory);
}

