<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Packages\PackageRegistration;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$prefix = sys_get_temp_dir() . '/fs-package-route-' . bin2hex(random_bytes(8));
$manifests = $prefix . '/share/FreeSense/web-packages';
$assets = $prefix . '/www/assets/packages/demo';
mkdir($manifests, 0700, true);
mkdir($assets, 0700, true);
mkdir($prefix . '/FreeSense/web', 0700, true);
$router = new ManagementRouter($prefix, $prefix, '', '', 0);
$register = static function (string $id, string $path, string $module = 'demo') use ($manifests): void {
	file_put_contents("$manifests/$id.json", json_encode(['id' => $id, 'pagePath' => $path, 'module' => $module,
		'title' => 'Demo', 'area' => 'packages.demo', 'pageGrant' => 'page-demo', 'provider' => 'FreeSense\\Packages\\Demo\\Page',
		'operations' => new stdClass()], JSON_THROW_ON_ERROR));
};
$request = static function (string $path, int $expected, string $method = 'GET', ?string $body = null) use ($router): void {
	$response = $router->dispatch(['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80,
		'REQUEST_METHOD' => $method, 'REQUEST_URI' => $path])->packet();
	if ($response['status'] !== $expected || ($body !== null && $response['body'] !== $body)) {
		throw new RuntimeException("Unexpected $method response for $path.");
	}
};
try {
	file_put_contents("$prefix/FreeSense/web/shell.html", 'shell');
	file_put_contents("$assets/page.js", 'module');
	$request('/vpn/demo', 404);
	$request('/assets/packages/demo/page.js', 404);
	$register('demo', '/vpn/demo');
	$request('/vpn/demo', 200, body: 'shell');
	$request('/assets/packages/demo/page.js', 200, body: 'module');
	$request('/assets/packages/demo/page.js', 405, 'POST');
	$request('/assets/packages/demo/page.js?extra=1', 400);
	$request('/assets/packages/demo/other.js', 404);
	$register('demo-alt', '/vpn/demo');
	$request('/vpn/demo', 404);
	$register('demo-alt', '/services/dns');
	if (isset(PackageRegistration::installed($prefix)['demo-alt'])) {
		throw new RuntimeException('A package shadowed a System route.');
	}
	$register('demo-alt', '/vpn/demo/alt', '../demo');
	$request('/vpn/demo/alt', 404);
	unlink("$assets/page.js");
	symlink("$prefix/FreeSense/web/shell.html", "$assets/page.js");
	$request('/assets/packages/demo/page.js', 404);
} finally {
	foreach (glob("$manifests/*.json") as $file) {
		unlink($file);
	}
	unlink("$assets/page.js");
	unlink("$prefix/FreeSense/web/shell.html");
	foreach ([$assets, dirname($assets), dirname($assets, 2), dirname($assets, 3), $manifests, dirname($manifests),
		dirname($manifests, 2), "$prefix/FreeSense/web", "$prefix/FreeSense", $prefix] as $directory) {
		rmdir($directory);
	}
}
echo "Optional pages and assets respect registration, route ownership and request boundaries.\n";
