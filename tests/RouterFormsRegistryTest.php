<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* The forms registry of an administrator names every command and read; each one is built by the router itself. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementRouter;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$directory = sys_get_temp_dir() . '/fs20-forms-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
try {
	$secret = str_repeat('a', 43);
	$xml = str_replace("<restapi>\n\t\t<apitoken>", "<restapi>\n\t\t<enable></enable>\n\t\t<apitoken><username>admin</username><id>0123456789ab</id><hash>"
		. hash('sha256', $secret) . "</hash><created>1</created></apitoken>\n\t\t<apitoken>", file_get_contents(__DIR__ . '/fixtures/accounts/pinned-config.xml'));
	file_put_contents($directory . '/config.xml', $xml);
	chmod($directory . '/config.xml', 0600);
	new ConfigurationStore($directory)->document();
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $directory, '', '', 0);
	$packet = $router->dispatch(['HTTP_HOST' => '127.0.0.1:8080', 'SERVER_PORT' => 8080, 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_METHOD' => 'GET',
		'REQUEST_URI' => '/api/v1/forms', 'HTTP_AUTHORIZATION' => 'Bearer fsk_0123456789ab_' . $secret])->packet();
	if ($packet['status'] !== 200) {
		throw new RuntimeException('The forms registry answered ' . $packet['status'] . '.');
	}
	$operations = (array)$packet['body']['data']['operations'];
	foreach (ManagementRouter::systemCommands() as $id => $command) {
		// The own second factor is offered to browser sessions only, and this registry is read with a key.
		if ($command->permission() === FreeSense\Auth\ApiPermission::OwnTwoFactor) {
			if (isset($operations[$id])) throw new RuntimeException("An API key is offered $id.");
			continue;
		}
		if (!isset($operations[$id])) {
			throw new RuntimeException("The administrator's registry misses the command $id.");
		}
	}
	foreach (['openvpnStatus', 'routes', 'gatewayStatus', 'dhcpLeases', 'systemInfo', 'tables', 'arp', 'firewallLogs'] as $read) {
		if (!isset($packet['body']['data']['reads'][$read])) {
			throw new RuntimeException("The administrator's registry misses the read $read.");
		}
	}
	echo 'Forms registry: ' . count($operations) . " operations and the guarded reads are built for an administrator.\n";
} finally {
	foreach (glob($directory . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		if (is_file($file)) {
			unlink($file);
		}
	}
	@rmdir($directory);
}
