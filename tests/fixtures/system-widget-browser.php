<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\{FormError,ManagementResponse,ManagementRouter};
use FreeSense\System\SystemStatus;

$prefix=dirname(__DIR__,2);
require "$prefix/FreeSense/autoload.php";
require dirname(__DIR__) . '/FakeSystemFacts.php';
$facts = new FakeSystemFacts();
foreach (explode("\n", (string)file_get_contents('/check/system-sysctl')) as $line) {
	[$name, $text] = array_pad(explode(':', $line, 2), 2, '');
	$text = trim($text);
	if (preg_match('/^\{ sec = (\d+), usec = (\d+) \}/', $text, $time)) {
		$facts->values[$name] = ['sec' => (int)$time[1], 'usec' => (int)$time[2]];
		$facts->boot = (int)$time[1];
	} elseif ($name === 'kern.cp_times') {
		$facts->values[$name] = array_map(intval(...), explode(' ', $text));
	} elseif ($name !== '') {
		$facts->values[$name] = ctype_digit($text) ? (int)$text : $text;
	}
}
// Once the browser script asks for CPU load, every reading advances the ticks by the same step, so several live readers
// (the widget and its chart) each see 35% usage instead of an unchanged counter.
if (is_file('/check/cpu-advance')) {
	$steps = (int)@file_get_contents('/check/cpu-advance') + 1;
	@file_put_contents('/check/cpu-advance', (string)$steps);
	foreach ([30, 0, 10, 10, 50, 10, 0, 10, 0, 80] as $index => $step) {
		$facts->values['kern.cp_times'][$index] += $step * $steps;
	}
}
$facts->kenv = ['smbios.system.product' => 'Lab appliance', 'smbios.bios.vendor' => 'Lab firmware', 'smbios.bios.version' => 'A2'];
$facts->swap = ['devices' => 1, 'pages' => 262144, 'used' => 32768];
$facts->pagesize = 4096;
// The browser scripts count live metric reads (the dashboard must not poll while paused).
if (explode('?', (string)($_SERVER['REQUEST_URI'] ?? ''), 2)[0] === SystemStatus::LIVE) {
	@file_put_contents('/check/live-reads', "read\n", FILE_APPEND);
}
// And the identity reads: the widget reads them once and keeps them while live values refresh.
if (explode('?', (string)($_SERVER['REQUEST_URI'] ?? ''), 2)[0] === SystemStatus::INFO) {
	@file_put_contents('/check/info-reads', "read\n", FILE_APPEND);
}
try {
	$reader = new SystemStatus('/check/system-runtime','/check/system-etc',$facts);
	$response=(new ManagementRouter($prefix,getenv('FREESENSE_CONFIG_DIR'),'', '',0,systemStatus:$reader))->dispatch($_SERVER);
} catch (FormError $error) { $response=$error->response(); }
catch (Throwable) { $response=ManagementResponse::error(503,'unavailable','System observations are unavailable.'); }
$response->send();
