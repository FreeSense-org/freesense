<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Network\Gateways\GatewayGroupGeneration;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $value,string $message): void { if (!$value) throw new LogicException($message); }
function refuses(callable $operation): void {
	try { $operation(); } catch (DomainException|InvalidArgumentException|RuntimeException) { return; }
	throw new LogicException('Expected an invalid reviewed route pool to be rejected.');
}
$group4 = str_repeat('8',32);
$group6 = str_repeat('9',32);
$b = str_repeat('a',32);
$c = str_repeat('b',32);
$link = static fn(string $gateway,string $role,string $device,string $primary,int $prefix): array =>
	['link'=>compact('gateway','role','device','primary','prefix'),'monitor_disabled'=>false];
$record = ['groups'=>[
	['id'=>$group4,'name'=>'Balanced','trigger'=>'down','members'=>[
		['gateway'=>'wan4','tier'=>1],['gateway'=>$b,'tier'=>1],['gateway'=>$c,'tier'=>2]]],
	['id'=>$group6,'name'=>'Scoped','trigger'=>'down','members'=>[['gateway'=>'wan6','tier'=>1]]],
],'gateways'=>[
	$b=>$link('192.0.2.3','opt1','em2','192.0.2.2',24),
	$c=>$link('192.0.2.4','opt1','em2','192.0.2.2',24),
	'wan4'=>$link('198.51.100.1','wan','em1','198.51.100.2',24),
	'wan6'=>$link('fe80::1','wan','em1','2001:db8::2',64),
],'virtual_ips'=>[]];
$catalog = GatewayGroupGeneration::fromInput($record);
$one = $catalog->referenced([$group4]);
$d = $record;
$d['groups'][1]['trigger'] = 'downloss';
$changed = GatewayGroupGeneration::fromInput($d);
check($changed->digest !== $catalog->digest && $changed->referenced([$group4])->digest === $one->digest,
	'An unrelated group changed the rule approval identity.');
$d['groups'][0]['members'][1]['tier'] = 2;
check(GatewayGroupGeneration::fromInput($d)->referenced([$group4])->digest !== $one->digest,'Tier change disappeared from the rule approval identity.');
$approved = $catalog->referenced([$group6,$group4]);
$path = static fn(string $device,string $gateway,string $source): array => compact('device','gateway','source');
$decision = [
	$group4=>['state'=>'available','tier'=>1,'members'=>['wan4',$b],'paths'=>[
		'wan4'=>$path('em1','198.51.100.1','198.51.100.2'),$b=>$path('em2','192.0.2.3','192.0.2.2')]],
	$group6=>['state'=>'available','tier'=>1,'members'=>['wan6'],'paths'=>['wan6'=>$path('em1','fe80::1%em1','fe80::abcd%em1')]],
];
$route = GatewayRuleRoutes::fromSelection($approved,$decision);
check($route->routeTo($group4,RuleFamily::Ipv4,'fallback') === ' route-to { (em1 198.51.100.1) (em2 192.0.2.3) } round-robin','Equal tier pool or configured ordering changed.');
check($route->routeTo($group6,RuleFamily::Ipv6,'skip') === ' route-to (em1 fe80::1%em1)','Lost the native IPv6 scope.');
$input = $route->input();
$weighted = $record + ['weights'=>[$b=>3,$c=>5]];
$w = GatewayGroupGeneration::fromInput($weighted);
check($w->input() === $weighted && $w->referenced([$group6])->input() === $catalog->referenced([$group6])->input(), 'Unrelated weight changed another group.');
$routes = GatewayRuleRoutes::fromSelection($w,$decision)->withSticky(true);
$pool = $routes->routeTo($group4,RuleFamily::Ipv4,'skip');
check(substr_count($pool,'(em1 198.51.100.1)')===2 && substr_count($pool,'(em2 192.0.2.3)')===6 && str_ends_with($pool,'round-robin sticky-address'),
	'Mixed 1:3 weighted sticky pool changed.');
check($routes->routeTo($group6,RuleFamily::Ipv6,'fallback') === ' route-to (em1 fe80::1%em1)','Single scoped IPv6 next hop gained a pool.');
check(GatewayRuleRoutes::fromInput($routes->input())->input()===$routes->input() && !isset($route->input()['sticky']),
	'Sticky journal failed to recover or changed historical bytes.');
$one = $routes->input(); unset($one['selected'][$group4]['wan4']);
check(GatewayRuleRoutes::fromInput($one)->routeTo($group4,RuleFamily::Ipv4,'skip')===' route-to (em2 192.0.2.3)','A lone high-weight next hop expanded.');
$limit=\FreeSense\Network\Gateways\GatewayLoadBalancing::repetitions([1,1,10,30,30,30,30,30,30]);
check(array_sum($limit)===384,'Exact native bound failed.');
refuses(fn()=>\FreeSense\Network\Gateways\GatewayLoadBalancing::repetitions([1,2,10,30,30,30,30,30,30]));
foreach ([[$b=>0],[$b=>1],[$b=>'3'],[$b=>31],['wan6'=>2],[str_repeat('f',32)=>2]] as $badWeights) {
	refuses(fn()=>GatewayGroupGeneration::fromInput(array_replace($record,['weights'=>$badWeights])));
}
$badSticky = $routes->input(); $badSticky['sticky']=false;
refuses(fn()=>GatewayRuleRoutes::fromInput($badSticky));

check(GatewayRuleRoutes::fromInput(json_decode(json_encode($input,JSON_THROW_ON_ERROR),true))->input() === $input,'Durable selection did not replay exactly.');
$closed = $input;
$closed['selected'][$group4] = [];
$empty = GatewayRuleRoutes::fromInput($closed);
check($empty->routeTo($group4,RuleFamily::Ipv4,'skip') === null && $empty->routeTo($group4,RuleFamily::Ipv4,'fallback') === '',
	'All-down skip and normal-FIB pass were conflated.');
check($empty->routeTo($group6,RuleFamily::Ipv6,'skip') === $route->routeTo($group6,RuleFamily::Ipv6,'skip'),'One pool losing health changed an independent family.');
$closed['selected'][$group4] = [$c=>'192.0.2.2'];
check(GatewayRuleRoutes::fromInput($closed)->routeTo($group4,RuleFamily::Ipv4,'skip') === ' route-to (em2 192.0.2.4)','Second tier resolution changed.');
refuses(fn()=>$route->routeTo($group6,RuleFamily::Ipv4,'skip'));
refuses(fn()=>$route->routeTo($group4,RuleFamily::Ipv4,'block'));
refuses(fn()=>$route->routeTo(str_repeat('f',32),RuleFamily::Ipv4,'fallback'));
foreach ([['wan4'=>'198.51.100.2',$c=>'192.0.2.2'],[$b=>'192.0.2.2','wan4'=>'198.51.100.2'],['wan4'=>'192.0.2.1'],['unknown'=>'198.51.100.1']] as $wrong) {
	$bad = $input; $bad['selected'][$group4] = $wrong; refuses(fn()=>GatewayRuleRoutes::fromInput($bad));
}
foreach (['fe80::abcd','fe80::abcd%em2','2001:db8::2%em1','fe80:0::abcd%em1'] as $wrong) {
	$bad = $input; $bad['selected'][$group6]['wan6'] = $wrong; refuses(fn()=>GatewayRuleRoutes::fromInput($bad));
}
$bad = $decision; $bad[$group4]['paths']['wan4']['gateway'] = '198.51.100.3'; refuses(fn()=>GatewayRuleRoutes::fromSelection($approved,$bad));
$bad = $decision; $bad[$group6]['paths']['wan6']['device'] = 'em2'; refuses(fn()=>GatewayRuleRoutes::fromSelection($approved,$bad));
$bad = $decision; $bad[$group4]['tier'] = 2; refuses(fn()=>GatewayRuleRoutes::fromSelection($approved,$bad));
echo "One and equal-tier route pools, bound link-local source and next hop, immutable replay, unrelated edits, mixed-family refusal and both pinned all-down choices passed.\n";
