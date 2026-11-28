<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/**
 * One stored `openvpn-server`, `openvpn-client` or `openvpn-csc` record with the pinned element names, in stored order.
 * Values are the element texts; a present but empty element (the pinned `true`) is the empty string. `has()` is the
 * pinned `isset()`, `on()` the pinned truthiness of a value (`''` and `'0'` are off).
 */
final readonly class OpenVpnEntry {
	public const array KINDS = ['server', 'client', 'csc'];

	/** @param array<string,string> $values */
	public function __construct(public string $kind, public array $values) {}

	public function has(string $name): bool {
		return array_key_exists($name, $this->values);
	}

	public function value(string $name, string $default = ''): string {
		return $this->values[$name] ?? $default;
	}

	public function on(string $name): bool {
		$value = $this->values[$name] ?? '';
		return $value !== '' && $value !== '0';
	}

	public function vpnid(): int {
		return (int)$this->value('vpnid', '0');
	}

	public function disabled(): bool {
		return $this->has('disable');
	}

	/** The device name ovpnsN or ovpncN (openvpn_name 'if'). */
	public function device(): string {
		return ($this->kind === 'server' ? 'ovpns' : 'ovpnc') . $this->vpnid();
	}

	/** The instance name serverN or clientN (openvpn_name 'generic'). */
	public function instance(): string {
		return $this->kind . $this->vpnid();
	}

	/** tun or tap: the device mode, tun when unset. */
	public function devMode(): string {
		return $this->value('dev_mode') === 'tap' ? 'tap' : 'tun';
	}

	/** The pinned modes that run a TLS server (and can take client specific overrides). */
	public function isTlsServer(): bool {
		return $this->kind === 'server' && in_array($this->value('mode'), ['p2p_tls', 'server_tls', 'server_user', 'server_tls_user'], true);
	}

	public function label(): string {
		$description = $this->value('description');
		return $description !== '' ? $description : ucfirst($this->kind) . ' ' . $this->vpnid();
	}

	public function with(array $values): self {
		return new self($this->kind, $values);
	}
}
