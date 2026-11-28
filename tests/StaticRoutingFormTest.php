<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\Routing\StaticRoutingForm;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkRouting(bool $valid, string $message): void {
	if (!$valid) throw new RuntimeException($message);
}

$directory = sys_get_temp_dir() . '/fs-routing-form-' . bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>198.51.100.9</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan></interfaces></freesense>');
	$allow = static fn(DOMDocument $doc) => true;
	$deny = static function(): never { throw new FormError(403,'forbidden','The caller no longer holds the grant.'); };
	$start = StaticRouting::draft($store->document())['revision'];
	$input = ['name'=>'UpstreamLaboratory','role'=>'lan','address'=>'192.0.2.2','enabled'=>true];
	$gw = StaticRoutingForm::CreateGateway->execute($store,['revision'=>$start]+$input,$allow);
	$route = StaticRoutingForm::CreateRoute->execute($store,['revision'=>$gw['revision'],'destination'=>'203.0.113.56','gateway'=>$gw['id'],'enabled'=>true],$allow);
	checkRouting(array_keys($gw) === ['revision','id'] && array_keys($route) === array_keys($gw),'A change disclosed other records.');

	$unchanged = $store->read();
	foreach (StaticRoutingForm::cases() as $command) {
		try {
			$command->execute($store,['revision'=>$route['revision']],$deny);
			throw new RuntimeException('Lost privilege was accepted.');
		} catch (FormError $error) {
			checkRouting($error->status === 403 && $store->read() === $unchanged,'Expected under-lock authorization.');
		}
	}
	try {
		StaticRoutingForm::EditGateway->execute($store,['revision'=>$gw['revision'],'id'=>$gw['id']]+$input,$allow);
		throw new RuntimeException('Stale change succeeded.');
	} catch (FormError $error) { checkRouting($error->status === 409,'Stale change should conflict.'); }

	$projections = [
		['gateways',$gw['id'],'203.0.113.56','192.0.2.2'],
		['routes',$route['id'],'UpstreamLaboratory','203.0.113.56/32'],
	];
	foreach ($projections as [$area,$id,$other,$value]) {
		$path = StaticRoutingForm::API . '/' . $area . '/edit/' . $id;
		$editor = StaticRoutingForm::editor($store->document(),$area,$path)->packet()['body']['data'];
		checkRouting(array_keys($editor) === ['revision','row','choices'] && $editor['row']['id'] === $id,'Invalid editor projection.');
		checkRouting(!str_contains(json_encode($editor['row']),$other) && str_contains(json_encode($editor['row'],JSON_UNESCAPED_SLASHES),$value),'Editor disclosed other rows.');
		$data = StaticRoutingForm::listing($store,$store->document(),$area)->packet()['body']['data'];
		checkRouting($data['confirmed']['pending'] === true,'Saved definitions should be marked pending in their own area.');
		checkRouting(count($data['rows']) === 1 && $data['rows'][0]['id'] === $id,'Incorrect routing list.');
		if ($area === 'gateways') {
			checkRouting(!str_contains(json_encode($data),'203.0.113.56') && $data['defaults'][0]['id'] === 'wan4','Gateway list leaked opposite inventory or lost system default.');
		} else {
			checkRouting($data['rows'][0]['role'] === 'lan' && !isset($data['defaults'],$data['gatewayChoices']),'Route list disclosed gateway inventory.');
		}
		checkRouting(StaticRoutingForm::editor($store->document(),$area,dirname($path).'/'.str_repeat('a',32))->packet()['status'] === 404,'Expected missing entry.');
	}
	foreach ([
		[TextFormat::RoutingGatewayHost,['192.0.2.2','fe80::1','fd00::d'],['fe80::1%em0','ff02::1','2001:db8::','192.0.2.2/32']],
		[TextFormat::RouteDestination,['198.18.0.0/15','2001:db8:4::/64','192.0.2.20','fdff::1'],['169.254.4.4','169.0.0.0/8','fe80::1','2001:db8:4::1/64','0.0.0.0/0']],
		[TextFormat::RoutingGatewayRef,['wan4','wan6',$gw['id']],['WAN4','lan','123']],
	] as [$format,$accept,$reject]) {
		foreach ($accept as $text) checkRouting($format->accepts($text),"Expected accepted $text.");
		foreach ($reject as $text) checkRouting(!$format->accepts($text),"Expected rejected $text.");
	}
	foreach ([['gateways',ApiPermission::Gateways,'page-system-gateways'],['routes',ApiPermission::StaticRoutes,'page-system-staticroutes']] as [$area,$grant,$page]) {
		checkRouting(ManagementRoute::resolve(StaticRoutingForm::API.'/'.$area)->permission() === $grant,'Incorrect page grant.');
		checkRouting($grant->permits([$page],['routing:read']) && !$grant->permits([$page],['status:read']),'Scope ceiling lost.');
	}
	echo "Gateway and static route commands, under-lock authorization, row projections, staged revisions and shared address formats passed.\n";
} finally {
	foreach (new DirectoryIterator($directory) as $file) if ($file->isFile()) unlink($file->getPathname());
	rmdir($directory);
}
