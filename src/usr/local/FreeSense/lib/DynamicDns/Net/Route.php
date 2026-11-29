<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Net;

/** How a request leaves the firewall: source address, address family, certificate check and proxy. */
final readonly class Route {
	/** @param ?array{url:string,port:?int,user:string,password:string} $proxy */
	public function __construct(public ?string $source = null, public ?int $family = null, public bool $verifyPeer = true,
		public ?array $proxy = null, public int $timeout = 60) {}
}
