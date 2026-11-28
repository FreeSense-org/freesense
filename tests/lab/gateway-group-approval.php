<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\CommandOutput;

/** The caller supplies the authorized loopback transport in its private three-VNET lab. */
return static function(ConfigurationStore $store, DOMDocument $doc, DOMElement $page, DOMElement $token, callable $request, string $online): void {
	$path = '/api/v1/routing/groups';
	$ownership = static function() use($store): array {
		$streams = [];
		foreach (['rules','nat','Tables'] as $stream) {
			$read = CommandOutput::read(['/sbin/pfctl','-s',$stream],1048576);
			if ($read->exitCode !== 0) throw new RuntimeException('Could not read the current native filter owner.');
			$streams[$stream] = hash('sha256',$read->stdout);
		}
		foreach ([4,6] as $family) $streams['default'.$family] = (new IpDefaultRoute(CommandOutput::read(...),$family))->current(0);
		$streams['receipt'] = hash_file('sha256',$store->directory.'/static-route-ownership.json');
		return $streams;
	};
	$beforeNative = $ownership();
	$scope = $token->getElementsByTagName('scopes')->item(0);
	$scope->textContent = 'routing:write';
	$page->textContent = 'page-system-gatewaygroups';
	$gateways = array_column(StaticRouting::definitions($doc)['gateways'],null,'name');
	$quiet = $gateways['NoEcho']['id'];
	$fields = ['name'=>'GroupIPv4','trigger'=>'downloss','members'=>[['gateway'=>$quiet,'tier'=>1],['gateway'=>$online,'tier'=>2]]];
	$getRevision = static fn(): string => GatewayGroups::draft($doc)['revision'];
	$id4 = GatewayGroups::save($doc,$getRevision(),null,$fields)['id'];
	$id6 = GatewayGroups::save($doc,$getRevision(),null,['name'=>'GroupIPv6','members'=>[['gateway'=>'wan6','tier'=>1]]])['id'];
	$store->save($doc->saveXML());
	$journal = new GatewayGroupActivation($store);
	$current = static fn(): array => $store->withLockedDocument(static fn(DOMDocument $locked): array => $journal->decisions($locked,time())['groups']);
	$approve = static fn(array $view): array => ['revision'=>$view['revision'],'approvalRevision'=>$view['approval']['revision']];
	$get = static fn(): array => $request($path,200)['data'];
	$before = $get();
	if (!$before['approval']['pending'] || $current()) throw new RuntimeException('An unapproved group produced a decision.');
	$page->textContent = 'page-system-gateways-editgatewaygroups';
	$store->save($doc->saveXML());
	$request($path.'/approve',403,'approveGatewayGroups',$approve($before));
	$page->textContent = 'page-system-gatewaygroups';
	$store->save($doc->saveXML());
	$request($path.'/approve',200,'approveGatewayGroups',$approve($before));
	$request($path.'/approve',409,'approveGatewayGroups',$approve($before));
	$first = $get();
	$rows = $current();
	if ($first['approval']['pending'] || $rows[$id4]['members'] !== [$online] || $rows[$id4]['tier'] !== 2 || $rows[$id6]['members'] !== ['wan6']) {
		throw new RuntimeException('Approved group choices differed from the live independently observed gateway results.');
	}
	$ip4 = $rows[$id4]['paths'][$online];
	$ip6 = $rows[$id6]['paths']['wan6'];
	if ($ip4['source'] !== '198.51.100.2' || $ip4['gateway'] !== '198.51.100.3' || $ip6['gateway'] !== 'fe80::5%'.$ip6['device']
		|| !str_starts_with($ip6['source'],'fe80:') || !str_ends_with($ip6['source'],'%'.$ip6['device'])) throw new RuntimeException('Bound gateway source or zone changed.');
	$fields['trigger'] = 'down';
	GatewayGroups::save($doc,$getRevision(),$id4,$fields);
	$store->save($doc->saveXML());
	if ($current()[$id4]['members'] !== [$online]) throw new RuntimeException('A saved change altered the approved choice.');
	$request($path.'/approve',200,'approveGatewayGroups',$approve($get()));
	if ($current()[$id4]['members'] !== [$quiet]) throw new RuntimeException('Loss-permissive trigger did not select the original tier.');
	$second = $get();
	$request($path.'/rollback',200,'rollbackGatewayGroups',['revision'=>$second['approval']['revision']]);
	$request($path.'/rollback',409,'rollbackGatewayGroups',['revision'=>$second['approval']['revision']]);
	$after = $get();
	if ($current()[$id4]['members'] !== [$online] || $after['approval']['approved'] !== $first['approval']['approved']
		|| !$after['approval']['pending'] || $after['approval']['revision'] === $first['approval']['revision']) throw new RuntimeException(
			'Gateway group rollback did not restore the exact original choice.');
	$scope->textContent = 'status:read';
	$page->textContent = 'page-status-gatewaygroups';
	$store->save($doc->saveXML());
	$statusPath = '/api/v1/status/gateways/groups';
	$status = $request($statusPath,200)['data'];
	$groups = array_column($status['groups'],null,'name');
	$four = $groups['GroupIPv4'];
	$six = $groups['GroupIPv6'];
	if (!$status['pending'] || $four['trigger'] !== 'downloss' || $four['tier'] !== 2 || $four['state'] !== 'online'
		|| $four['members'] !== [['gateway'=>$quiet,'tier'=>1,'selected'=>false],['gateway'=>$online,'tier'=>2,'selected'=>true]]
		|| $status['gateways'][$quiet]['state'] !== 'down' || $status['gateways'][$online]['state'] !== 'online'
		|| $six['tier'] !== 1 || $status['gateways']['wan6']['address'] !== $ip6['gateway']
		|| $status['gateways']['wan6']['source'] !== $ip6['source'] || isset($status['revision']) || isset($status['approval'])) {
		throw new RuntimeException('Gateway group HTTP status did not match the approved generation, measured failover or scoped source.');
	}
	$request($path,403);
	$request('/api/v1/status/gateways',403);
	$page->textContent = 'page-status-gateways';
	$store->save($doc->saveXML());
	$request($statusPath,403);
	echo "Group status HTTP 200 displayed the approved group names, measured down/online states, Tier 2 and scoped IPv6 source. Draft trigger stayed private. Independent grant denials returned 403.\n";
	if ($ownership() !== $beforeNative) throw new RuntimeException('Group approval or rollback changed the native PF, FIB default or static route owner.');
	echo "Within the approval transaction fixture, PF filter/NAT/table names, both native FIB defaults and static route owner receipt matched before and after.\n";
	echo "Gateway Groups HTTP approved and rolled back two generations, refused the editor-only actor and stale retries, and preserved the newer draft.\n";
	echo "Measured silent first-tier IPv4, responsive second tier, and exact IPv6 link-local source/route scope selected according to each approved trigger.\n";
};
