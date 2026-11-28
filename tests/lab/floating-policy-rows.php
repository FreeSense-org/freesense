<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Synthetic, paired-family fixtures for the production ordered-rule CLI. */
$kind=$argv[1];
$rules=[];
foreach (['inet','inet6'] as $family) {
	$base=['enabled'=>true,'family'=>$family,'source'=>'any','destination'=>'any','protocol'=>'tcp/udp','destination_port'=>31004];
	$floating=static fn(string $action,string $dir,bool $quick,array $ifs):array =>
		['traffic'=>'floating','action'=>$action,'direction'=>$dir,'quick'=>$quick,'interfaces'=>$ifs]+$base;
	$ordinary=static fn(string $action):array=>['action'=>$action]+$base;
	$familyRules=match($kind){
		'historical'=>[$ordinary('pass')],
		'baseline'=>[$floating('match','out',false,['wan']),$ordinary('pass')],
		'out-soft-block'=>[$floating('block','out',false,['wan']),$ordinary('pass')],
		'out-quick-block'=>[$floating('block','out',true,['wan']),$ordinary('pass')],
		'out-pass-first'=>[$floating('pass','out',true,['wan']),$floating('block','out',true,['wan']),$ordinary('pass')],
		'in-soft-block'=>[$floating('block','in',false,['lan']),$ordinary('pass')],
		'in-quick-block'=>[$floating('block','in',true,['lan']),$ordinary('pass')],
		'in-soft-pass'=>[$floating('pass','in',false,['lan']),$ordinary('block')],
		'in-quick-pass'=>[$floating('pass','in',true,['lan']),$ordinary('block')],
		'both'=>[$floating('pass','any',true,['lan','wan'])],
		'match-only'=>[$floating('match','any',false,[])],
		'match-quick'=>[$floating('match','in',true,['lan']),$ordinary('pass')],
		'out-only'=>[$floating('pass','out',true,['wan'])],
		'reject'=>[$floating('reject','in',true,['lan']),$ordinary('pass')],
		default=>throw new RuntimeException('Unknown case.')
	};
	array_push($rules,...$familyRules);
}
echo json_encode($rules,JSON_THROW_ON_ERROR),"\n";
