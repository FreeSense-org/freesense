<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\Firewall\Aliases\PortRange;
use InvalidArgumentException;

/** The LAN HTTPS listener as the transport needs it: one address and port, one source network, one certificate. */
final readonly class ListenerEndpoint {
	public function __construct(public string $address, public int $port, public string $client,
		public string $fingerprint, public bool $webui = true,
		/** HTTP Strict Transport Security, on unless System > Advanced > Admin Access disables it (`webgui/disablehsts`). */
		public bool $hsts = true) {
		if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || !PortRange::validPort($port)
			|| !preg_match('#\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2}\z#', $client)
			|| !preg_match('/\A[a-f0-9]{64}\z/', $fingerprint)) {
			throw new InvalidArgumentException('Invalid WebUI listener.');
		}
	}
}
