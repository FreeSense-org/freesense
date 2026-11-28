<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Management\ServerCertificate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$directory = realpath(sys_get_temp_dir()) . '/fs-management-cert-' . bin2hex(random_bytes(8));
function certificateRejected(Closure $attempt): void {
	try {
		$attempt();
	} catch (RuntimeException|InvalidArgumentException) {
		return;
	}
	throw new LogicException('Accepted invalid private TLS material.');
}
try {
	foreach (['127.0.0.1', '0.0.0.0', '192.0.2.1/24', '::1', '../key.pem'] as $bad) {
		certificateRejected(static fn () => ServerCertificate::forAddress($directory, $bad, true));
	}
	certificateRejected(static fn () => ServerCertificate::forAddress($directory, '192.0.2.1'));
	$pair = ServerCertificate::forAddress($directory, '192.0.2.1', true);
	$second = ServerCertificate::forAddress($directory, '192.0.2.2', true);
	if ($pair->fingerprint === $second->fingerprint || !preg_match('/^[a-f0-9]{64}$/D', $pair->fingerprint)
		|| $pair->fingerprint !== ServerCertificate::forAddress($directory, '192.0.2.1', true)->fingerprint) {
		throw new RuntimeException('The address did not retain its own device certificate.');
	}
	chmod($pair->key, 0644);
	clearstatcache();
	certificateRejected(static fn () => ServerCertificate::forAddress($directory, '192.0.2.1'));
	chmod($pair->key, 0600);
	copy($second->certificate, $pair->certificate);
	certificateRejected(static fn () => ServerCertificate::forAddress($directory, '192.0.2.1'));
	unlink($pair->key);
	symlink($second->key, $pair->key);
	certificateRejected(static fn () => ServerCertificate::forAddress($directory, '192.0.2.1'));
	echo "Persistent address-specific TLS identity, private permissions and key/certificate checks passed.\n";
} finally {
	foreach (['192.0.2.1', '192.0.2.2'] as $address) {
		foreach (['cert.pem', 'key.pem'] as $file) {
			$path = "$directory/$address/$file";
			if (file_exists($path) || is_link($path)) {
				unlink($path);
			}
		}
		if (is_dir("$directory/$address")) {
			rmdir("$directory/$address");
		}
	}
	if (is_file("$directory/service.lock")) {
		unlink("$directory/service.lock");
	}
	if (is_dir($directory)) {
		rmdir($directory);
	}
}
