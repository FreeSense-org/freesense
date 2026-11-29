<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

/** One REST API listener as 1.2 stored it in `restapi/apilistener`: an extra HTTPS port that serves only /api/. */
final readonly class RestApiListener {
	public const int DEFAULT_PORT = 8443;
	public const int DEFAULT_RATE = 10;

	public function __construct(public string $id, public bool $enable, public string $descr, public string $address, public int $port,
		public string $certref, public bool $readonly, public string $allowednetworks, public int $ratelimit, public bool $firewall,
		/** False only for the plain HTTP port of "Allow HTTP"; configured listeners always use HTTPS. */
		public bool $tls = true) {}

	public function name(): string {
		return $this->descr !== '' ? $this->descr : 'Listener :' . $this->port;
	}

	/** @return list<string> the listener's own allowed networks (empty: the general setting applies) */
	public function networks(): array {
		return array_values(array_filter(RestApiNetworks::split($this->allowednetworks), RestApiNetworks::valid(...)));
	}

	/** @return array<string,string|int|bool> */
	public function view(): array {
		return get_object_vars($this);
	}
}
