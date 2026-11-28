<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Routing\KernelRouteTable;
use FreeSense\Network\Routing\RouteTableFilter;

if (PHP_OS!=='FreeBSD' || !in_array($argc,[3,5],true)) throw new RuntimeException('Supply a private routing lab prefix and the expected route configuration.');
$prefix=$argv[1];
require "$prefix/FreeSense/autoload.php";
$reader = new KernelRouteTable();
if ($argc===3 && $argv[2]==='--empty') {
	foreach (['ipv4','ipv6'] as $family) {
		$empty=$reader->read(RouteTableFilter::fromInput(['family'=>$family],[]));
		if ($empty['total']!==0 || $empty['rows']!==[] || $empty['defaults']!==[]) throw new RuntimeException('Expected an empty diagnostic FIB.');
	}
	echo "Both uninitialized FIB families returned valid empty snapshots.\n";
	exit;
}
[, ,$device,$v4,$v6]=$argv;
foreach (['ipv4'=>$v4,'ipv6'=>$v6] as $family=>$network) {
	$full=$reader->read(RouteTableFilter::fromInput(['family'=>$family],[]));
	$filtered=$reader->read(RouteTableFilter::fromInput(['family'=>$family,'network'=>$network,'interface'=>'wan'],['wan'=>$device]));
	if ($full['fib']!==0 || $full['total']<3 || !$full['defaults'] || !in_array($device,$full['devices'],true)) {
		throw new RuntimeException('Missing expected default route or native interface.');
	}
	if ($filtered['matched']<1 || array_filter($filtered['rows'],static fn($row)=>$row['device']!==$device || $row['destination']==='default')) {
		throw new RuntimeException('The expected scoped destination was not present on the selected interface.');
	}
	if ($family==='ipv6' && !array_any($filtered['rows'],static fn(array $row):bool=>str_starts_with($row['gateway'],'fe80:') && str_ends_with($row['gateway'],'%'.$device))) {
		throw new RuntimeException('IPv6 route lost its native next-hop scope.');
	}
	echo $family.' diagnostics read FIB 0, '.$full['total'].' live entries, '.$filtered['matched'].' scoped matches on '.$device.".\n";
}
