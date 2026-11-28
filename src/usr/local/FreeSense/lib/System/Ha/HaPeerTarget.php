<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/** Where and how to reach the other node: address, HTTPS port and how its certificate is trusted. */
final readonly class HaPeerTarget {
	/** @param string $pin SHA-256 fingerprint (64 lower-case hex) of the only accepted certificate, or '' @param string $caPem extra trusted CA certificates (PEM), or '' */
	public function __construct(public string $address, public int $port, public string $pin, public bool $insecure, public string $caPem = '') {}

	/** The authority part of a URL and of the Origin header. */
	public function authority(): string {
		$host = str_contains($this->address, ':') ? '[' . $this->address . ']' : $this->address;
		return $this->port === 443 ? $host : $host . ':' . $this->port;
	}

	/** How the certificate is checked, for the status line. */
	public function trust(): string {
		return $this->pin !== '' ? 'fingerprint' : ($this->insecure ? 'none' : 'authority');
	}
}
