<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/* One relative PSR-4 mapping works in the source and installed trees. */
spl_autoload_register(static function (string $name): void {
	if (!str_starts_with($name, 'FreeSense\\')) {
		return;
	}
	$relative = substr($name, strlen('FreeSense\\'));
	if (!preg_match('/^[A-Za-z_][A-Za-z_0-9]*(?:\\\\[A-Za-z_][A-Za-z_0-9]*)*$/D', $relative)) {
		return;
	}
	$file = __DIR__ . '/lib/' . str_replace('\\', '/', $relative) . '.php';
	if (is_file($file)) {
		require $file;
	}
});
