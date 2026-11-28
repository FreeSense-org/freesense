<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/**
 * Lifecycle of the WebUI's self-signed identity: created on first start for the LAN address, kept across restarts,
 * replaced when it is within 30 days of expiry. A replacement has a new fingerprint, which the console then shows.
 */
final class WebUiCertificate {
	public const int RENEW_WITHIN = 2592000;

	/** @param ?callable(string): bool $expiring Test seam: whether the certificate file needs replacing. */
	public static function ensure(string $directory, string $address, bool $create = true, ?callable $expiring = null): ServerCertificate {
		$pair = $directory . '/' . $address;
		$expiring ??= static fn (string $cert): bool => CommandOutput::read(['/usr/bin/openssl', 'x509', '-in', $cert, '-checkend',
			(string)self::RENEW_WITHIN, '-noout'], 1024)->exitCode !== 0;
		if ($create && is_dir($pair) && !is_link($pair) && is_file($pair . '/cert.pem') && $expiring($pair . '/cert.pem')) {
			self::retire($directory, $pair);
		}
		return ServerCertificate::forAddress($directory, $address, $create);
	}

	/** Remove the old identity under the same lock that creation uses, so a reader never sees half of a pair. */
	private static function retire(string $directory, string $pair): void {
		(new PrivateServiceState($directory))->exclusive(static function () use ($directory, $pair): void {
			if (realpath($pair) !== $pair || fileowner($pair) !== 0) {
				throw new RuntimeException('The private TLS identity is unavailable.');
			}
			$old = $directory . '/.retired-' . bin2hex(random_bytes(8));
			if (!rename($pair, $old)) {
				throw new RuntimeException('Could not retire the expiring TLS identity.');
			}
			foreach (['key.pem', 'cert.pem'] as $file) {
				if (is_file("$old/$file") && !is_link("$old/$file")) {
					unlink("$old/$file");
				}
			}
			@rmdir($old);
		});
	}
}
