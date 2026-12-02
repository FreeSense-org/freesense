<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Cloud\CloudMetadata;
use FreeSense\Cloud\CloudProvisioning;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\MonitorAccess;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$dir = rtrim(sys_get_temp_dir(), '/') . '/fs-fleet-cloud-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->editDocument(static function (DOMDocument $doc): void {
		MonitorAccess::install($doc, ['node'=>'node-' . str_repeat('a',16), 'controller'=>'https://controller.example',
			'role'=>'monitor', 'transport'=>'tunnel'], str_repeat('b',12), str_repeat('c',64));
	});
	$data = CloudMetadata::fromQuery(['instance_id'=>'new-instance', 'hostname'=>'example',
		'network'=>['interfaces'=>[['name'=>'vtnet0','dhcp4'=>true],['name'=>'vtnet1','addresses'=>['192.0.2.1/24']]]],
		'freesense'=>['fleet'=>['version'=>1,'mode'=>'attended','link'=>'https://fleet.invalid/fleet/join#' .
			bin2hex(random_bytes(6)) . '.' . str_repeat('a',43) . '.' . bin2hex(random_bytes(32)) . '.t']]]);
	$cloud = new CloudProvisioning($store, static function (): void {}, $dir . '/fleet');
	$result = $cloud->run($data, [['name'=>'vtnet0','mac'=>'02:00:00:00:00:01'],['name'=>'vtnet1','mac'=>'02:00:00:00:00:02']]);
	if ($result['state'] !== 'applied' || is_file($dir . '/fleet/seed.json')) throw new RuntimeException('An enrolled node staged a new cloud invitation.');
	echo "An enrolled Fleet node refused replacement cloud seed material.\n";
} finally {
	$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($dir);
}
