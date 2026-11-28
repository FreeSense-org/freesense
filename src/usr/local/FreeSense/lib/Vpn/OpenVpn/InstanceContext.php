<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/**
 * What the configuration writer needs from outside the stored record, resolved before rendering so the writer stays pure:
 * the local addresses of the selected interface, the MTU of an assigned tunnel interface, the members of host and network
 * aliases named in network fields, the DNS registration domain and the paths of the instance's files.
 */
final readonly class InstanceContext {
	public const string BASE = '/var/etc/openvpn';
	public const string CLI = '/usr/local/sbin/freesense-openvpn';
	public const string LINK = '/usr/local/libexec/freesense-openvpn-link';
	public const string AUTH_PLUGIN = '/usr/local/lib/openvpn/plugins/openvpn-plugin-auth-script.so';

	/**
	 * @param array<string,list<string>> $aliases host/network alias name => member networks (CIDR or FQDN, already resolved)
	 * @param ?string $learnDomain domain for the DNS Resolver's "register connected OpenVPN clients", null when off
	 * @param ?int $mtu MTU of the assigned and enabled interface of this device
	 * @param ?string $dhFile file of the selected DH length, null when that length is unavailable
	 */
	public function __construct(public string $instance, public ?string $localIpv4 = null, public ?string $localIpv6 = null,
		public ?int $mtu = null, public array $aliases = [], public ?string $learnDomain = null, public ?string $dhFile = null,
		public bool $hasCertificate = false, public bool $hasCrl = false, public ?string $bridgeIpv4 = null, public ?string $bridgeMask = null,
		public ?string $track6Prefix = null) {}

	public function directory(): string {
		return self::BASE . '/' . $this->instance;
	}

	public function path(string $file): string {
		return $this->directory() . '/' . $file;
	}
}
