<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

/**
 * The WebUI decision for one configuration document. As in 1.2 the firewall rules decide who reaches the listener: it serves
 * any client that gets to the LAN address, and only the anti-lockout rule (`lockout` ports, from the LAN interface) is
 * automatic. Without it, or from any other interface, an operator rule has to pass the traffic; the default deny stays.
 */
final readonly class WebUiResolution {
	public function __construct(public WebUiState $state, public ?string $mode, public int $port,
		public ?string $device = null, public ?string $address = null, public ?int $prefix = null, public ?string $client = null,
		public bool $hsts = true,
		/** @var list<int> ports the anti-lockout rule passes on the LAN; empty when System > Advanced disables it */
		public array $lockout = []) {}

	/** The listener accepts every source: reaching it is decided by the packet filter. */
	public const string ANY_CLIENT = '0.0.0.0/0';

	/** Listener wanted and permitted by the configuration. The permit is derived only from this state. */
	public function active(): bool {
		return $this->state === WebUiState::Active;
	}

	/** Active, or default-on and waiting for the next start to adopt it. */
	public function wanted(): bool {
		return $this->state === WebUiState::Active || $this->state === WebUiState::Pending;
	}

	/** The permit tuple of the firewall journal. */
	public function permit(): ?array {
		return !$this->active() ? null : ['device' => $this->device, 'address' => $this->address,
			'prefix' => $this->prefix, 'client' => self::ANY_CLIENT, 'port' => $this->port, 'lockout' => $this->lockout];
	}

	public function endpoint(string $fingerprint): ListenerEndpoint {
		if (!$this->wanted() || $this->address === null || $this->client === null) {
			throw new \DomainException($this->explain());
		}
		return new ListenerEndpoint($this->address, $this->port, self::ANY_CLIENT, $fingerprint, hsts: $this->hsts);
	}

	public function url(): ?string {
		return $this->address === null ? null : 'https://' . $this->address . ($this->port === 443 ? '' : ':' . $this->port) . '/';
	}

	public function explain(): string {
		return match ($this->state) {
			WebUiState::Active => 'The WebUI is enabled at ' . $this->url() . '.',
			WebUiState::Pending => 'The WebUI starts at ' . $this->url() . ' when the management service next starts.',
			WebUiState::Disabled => 'The WebUI was disabled on the physical console.',
			WebUiState::NoPassword => 'The WebUI needs an enabled administrator with a password. Set the administrator password first.',
			WebUiState::LanUnassigned => 'The WebUI needs a static IPv4 address on the LAN interface. Assign one with console option 2.',
		};
	}
}
