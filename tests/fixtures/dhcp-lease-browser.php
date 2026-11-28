<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRouter;

$prefix = dirname(__DIR__,2);
require "$prefix/FreeSense/autoload.php";
$read = static function(array $options): array {
	file_put_contents('/check/lease-reads', "read\n", FILE_APPEND);
	$json = @file_get_contents('/check/leases.json');
	if ($json === false) return ['state'=>'stopped','leases'=>[],'next'=>null];
	$rows = json_decode($json, true, flags:JSON_THROW_ON_ERROR);
	$cursor = ip2long($options['after'] ?? '0.0.0.0');
	$limit = $options['limit'] ?? 50;
	$matches = array_values(array_filter($rows,static fn(array $row):bool => ip2long($row['address'])>$cursor));
	if (empty($options['includeReservation'])) {
		foreach ($matches as &$row) unset($row['reservation']);
		unset($row);
	}
	$next = count($matches)>$limit ? $matches[$limit-1]['address'] : null;
	return ['state'=>'running','leases'=>array_slice($matches,0,$limit),'next'=>$next];
};
try {
	$response = (new ManagementRouter($prefix,getenv('FREESENSE_CONFIG_DIR'),'','',0,dhcpLeaseReader:$read))->dispatch($_SERVER);
} catch (FormError $error) {
	$response = $error->response();
} catch (Throwable) {
	$response = ManagementResponse::error(503, 'unavailable', 'The local management service is unavailable.');
}
$response->send();
