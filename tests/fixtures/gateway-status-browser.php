<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRouter;

$prefix=dirname(__DIR__,2);
require "$prefix/FreeSense/autoload.php";
$reader=static function(DOMDocument $doc): array {
	file_put_contents('/check/gateway-reads',"1\n",FILE_APPEND);
	$json=@file_get_contents('/check/gateway-samples');
	if ($json===false) throw new RuntimeException('The fixture monitor is unavailable.');
	return json_decode($json,true,flags:JSON_THROW_ON_ERROR);
};
$history = static function(string $range) use ($prefix): array {
	file_put_contents('/check/gateway-history-reads',"1\n",FILE_APPEND);
	$fixture = json_decode(file_get_contents('/check/history-targets'),true,flags:JSON_THROW_ON_ERROR);
	return (new \FreeSense\Network\Gateways\GatewayQualityHistory('/check/gateway-history'))->read($range,$fixture['at'],$fixture['targets']);
};
$groups = static function(): array {
	file_put_contents('/check/gateway-group-reads',"1\n",FILE_APPEND);
	$json = @file_get_contents('/check/gateway-group-snapshot');
	if ($json === false) throw new RuntimeException('The fixture group observations are unavailable.');
	return json_decode($json,true,flags:JSON_THROW_ON_ERROR);
};
try {
	$response=(new ManagementRouter($prefix,getenv('FREESENSE_CONFIG_DIR'),'', '',0,gatewayReader:$reader,gatewayHistory:$history,groupStatusReader:$groups))->dispatch($_SERVER);
} catch (FormError $error) { $response=$error->response(); }
catch (Throwable) { $response=ManagementResponse::error(503,'unavailable','The local management service is unavailable.'); }
$response->send();
