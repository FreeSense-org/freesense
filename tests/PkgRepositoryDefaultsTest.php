<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\Packages\SystemRepositories;

/* The System package switches off the FreeBSD repositories of /etc/pkg/FreeBSD.conf, so pkg sees only the FreeSense repositories. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$file = dirname(__DIR__) . '/src/usr/local/etc/pkg/repos/FreeBSD.conf';
$text = (string)file_get_contents($file);
foreach (['FreeBSD-ports', 'FreeBSD-ports-kmods', 'FreeBSD-base', 'FreeBSD'] as $name) {
	if (preg_match('/^' . preg_quote($name, '/') . ':\s*\{\s*enabled:\s*no\s*\}\s*$/m', $text) !== 1) {
		throw new RuntimeException("$name must be disabled in etc/pkg/repos/FreeBSD.conf.");
	}
}
if (preg_match('/\burl\s*:/', $text) === 1) {
	throw new RuntimeException('The override must not define a repository address.');
}
// The sibling port manifest exists only in the workspace (staged checks verify every shipped file against it in tools/check.py).
$plistFile = dirname(__DIR__, 2) . '/freesense-system-ports/security/FreeSense-system/pkg-plist';
if (is_file($plistFile) && !in_array('etc/pkg/repos/FreeBSD.conf', preg_split('/\R/', (string)file_get_contents($plistFile)), true)) {
	throw new RuntimeException('The override needs its pkg-plist line.');
}
// The FreeSense repository list ignores the override (no FreeSense* entry, nothing enabled).
$dir = sys_get_temp_dir() . '/fs20-pkgrepos-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	copy($file, "$dir/FreeBSD.conf");
	file_put_contents("$dir/FreeSense.conf", "FreeSense: {\n\turl: \"https://pkg.example.invalid/system\",\n\tsignature_type: \"fingerprints\",\n\tenabled: yes\n}\n");
	if ((new SystemRepositories($dir))->names() !== ['FreeSense']) {
		throw new RuntimeException('Only FreeSense repositories are system repositories.');
	}
} finally {
	array_map('unlink', glob("$dir/*") ?: []);
	rmdir($dir);
}
echo "pkg repository defaults checked.\n";
