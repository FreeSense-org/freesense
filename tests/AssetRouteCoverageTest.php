<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\ManagementRoute;

/*
 * Every script, stylesheet and font the shell loads before or after sign-in must resolve to a route of the real
 * management router. A file that exists in www/assets but has no route is served by fixtures yet answers 404 on the
 * appliance, which stops the shell from starting. Page modules registered in the page catalogue are served by
 * the catalogue and are covered by PageCatalogTest.
 */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$root = dirname(__DIR__) . '/src/usr/local/www';
$missing = [];
$count = 0;
foreach (['assets/shell', 'assets/shared', 'assets/third-party'] as $directory) {
	$iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$root/$directory", FilesystemIterator::SKIP_DOTS));
	foreach ($iterator as $file) {
		$relative = str_replace('\\', '/', substr($file->getPathname(), strlen($root) + 1));
		if (!preg_match('/\.(js|css|woff2|svg)$/', $relative)) {
			continue;
		}
		++$count;
		if (ManagementRoute::resolve('/' . $relative) === null) {
			$missing[] = '/' . $relative;
		}
	}
}
if ($missing !== []) {
	throw new RuntimeException('Assets without a management route: ' . implode(', ', $missing));
}
/* Bootstrap 6 ships a JavaScript module and four same-origin SVG masks (the policy forbids data: images): each needs the right type. */
foreach (['/assets/third-party/bootstrap/bootstrap.bundle.min.js' => 'text/javascript', '/assets/shared/bootstrap.js' => 'text/javascript',
	'/assets/shell/icons/check.svg' => 'image/svg+xml',
	'/assets/shell/icons/close.svg' => 'image/svg+xml', '/assets/shell/icons/indeterminate.svg' => 'image/svg+xml',
		'/assets/shell/icons/chevron.svg' => 'image/svg+xml', '/assets/shell/icons/search.svg' => 'image/svg+xml',
		'/assets/shell/icons/favicon.svg' => 'image/svg+xml'] as $path => $type) {
	$route = ManagementRoute::resolve($path);
	if ($route === null || $route->publicFile()[1] !== $type) {
		throw new RuntimeException("Wrong or missing route type for $path");
	}
}
echo "Asset route coverage: $count shell, shared, locale and third-party files resolve to routes.\n";
