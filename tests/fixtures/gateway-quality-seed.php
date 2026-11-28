<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Gateways\GatewayQualityHistory;
require '/check/prefix/FreeSense/autoload.php';
$archive=new GatewayQualityHistory('/check/gateway-history');
$start=1728000000;
$campus=['name'=>'Campus','source'=>'192.0.2.1','binding'=>hash('sha256','campus'),'metrics'=>null];
$spare=['name'=>'Spare','source'=>'192.0.2.3','binding'=>hash('sha256','spare'),'metrics'=>[null,null,100]];
for ($i=1;$i<=60;$i++) {
	$campus['metrics']=$i<=30 ? [1.5,0.25,0] : [null,null,100];
	$targets=['wan4'=>$campus,'wan6'=>$spare];
	$archive->record($start+$i*60,$targets);
}
file_put_contents('/check/history-targets',json_encode(['at'=>$start+3600,'targets'=>$targets],JSON_THROW_ON_ERROR));

