<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRouter;
use FreeSense\Network\Routing\KernelRouteTable;
use FreeSense\Network\Routing\RouteNameLookup;
use FreeSense\System\CommandOutput;

$prefix=dirname(__DIR__,2);
require "$prefix/FreeSense/autoload.php";
$reader=new KernelRouteTable(static function(int $family): array {
	file_put_contents('/check/route-reads',"$family\n",FILE_APPEND);
	$json=@file_get_contents("/check/routes-$family");
	if ($json===false) throw new RuntimeException('The fixture route table is unavailable.');
	return json_decode($json,true,flags:JSON_THROW_ON_ERROR);
}, new RouteNameLookup(static function(array $argv): CommandOutput {
	file_put_contents('/check/route-name-reads', "lookup\n",FILE_APPEND);
	return match ($argv[6]) {
		'198.51.100.2' => new CommandOutput(0,"198.51.100.2 primary-gateway.example\n"),
		'198.51.100.3' => new CommandOutput(0,"198.51.100.3 standby-gateway.example\n"),
		'fe80::2' => new CommandOutput(0,"fe80::2 scoped-gateway.example\n"),
		default => new CommandOutput(2,''),
	};
}));
try {
	$response=(new ManagementRouter($prefix,getenv('FREESENSE_CONFIG_DIR'),'', '',0,routeReader:$reader->read(...)))->dispatch($_SERVER);
} catch (FormError $error) { $response=$error->response(); }
catch (Throwable) { $response=ManagementResponse::error(503,'unavailable','The local management service is unavailable.'); }
$response->send();
