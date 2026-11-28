<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Gateways\GatewayQualityHistory;
if (PHP_OS !== 'FreeBSD' || $argc !== 2 || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
require '/usr/local/FreeSense/autoload.php';
$store = new ConfigurationStore('/cfg');
$now = time();
$targets = (new GatewayMonitor($store))->historyInputs($store->document(),$now);
$history = (new GatewayQualityHistory())->read('10m',$now,$targets);
$named = $targets[$argv[1]]['name'];
$row = $history['gateways']->{$named};
$loss = $history['gateways']->NoEcho['loss'];
$off = array_key_last(array_filter($loss,static fn($v)=>$v===100 || $v===100.0));
if ($off===null || $off < 2 || $row['loss'][$off] !== null || !is_numeric($row['delay'][$off-1])
	|| !is_numeric($row['delay'][$off-2])) throw new RuntimeException('The opt-out interval or persisted quality sample is missing.');
echo json_encode($history,JSON_THROW_ON_ERROR),"\n";
