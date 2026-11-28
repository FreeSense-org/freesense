<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Dhcp6;

use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Interfaces\StfTunnel;
use DOMDocument;
use FreeSense\System\Networking\NetworkingSettings;

/**
 * The DHCPv6 and SLAAC client service as boot, the interface page and the console see it: the configuration from the saved
 * document (interface settings, System > Advanced > Networking DUID, "DHCP6 Debug" and "Do not allow PD/Address release"),
 * the running client and the per-interface status of the last hook report.
 */
final readonly class Dhcp6Service {
	public function __construct(private Dhcp6Client $client, private Dhcp6Lease $leases = new Dhcp6Lease(),
		private Dhcp6NameServers $names = new Dhcp6NameServers(), private StfTunnel $tunnels = new StfTunnel()) {}

	public static function config(DOMDocument $doc, string $hook = DhcpcdConfig::HOOK): DhcpcdConfig {
		$networking = NetworkingSettings::fromDocument($doc);
		return new DhcpcdConfig(NetworkingSettings::ipv6Allowed($doc) ? Dhcp6ClientSettings::fromDocument($doc) : [],
			$networking->duid?->value, $networking->flag('dhcp6debug'), $hook, DefaultGatewaySelection::read($doc)['defaultgw6']);
	}

	public static function releaseOnStop(DOMDocument $doc): bool {
		return !NetworkingSettings::fromDocument($doc)->flag('dhcp6norelease');
	}

	public function apply(DOMDocument $doc): string {
		$config = self::config($doc);
		$state = $this->client->apply($config, self::releaseOnStop($doc));
		if ($state === 'stopped') {
			$this->forget($doc);
		}
		return $state;
	}

	public function stop(DOMDocument $doc): void {
		$this->client->stop(self::releaseOnStop($doc));
		$this->forget($doc);
		foreach (array_keys($this->tunnels->states()) as $role) {
			$this->tunnels->down($role);
		}
	}

	/** Bring the 6rd/6to4 tunnels in line (they need the IPv4 address of their interface). @return array<string,string> */
	public function applyTunnels(DOMDocument $doc): array {
		return $this->tunnels->apply($doc, DefaultGatewaySelection::read($doc)['defaultgw6']);
	}

	/** Drop the lease records and learned name servers of a stopped client, then rewrite the resolver if they were in use. */
	private function forget(DOMDocument $doc): void {
		$clients = Dhcp6ClientSettings::fromDocument($doc);
		$this->leases->clear(array_map(static fn(Dhcp6ClientSettings $c): string => $c->device, $clients));
		$changed = false;
		foreach ($clients as $client) {
			$changed = $this->names->remove($client->role) || $changed;
		}
		if ($changed) {
			self::refreshResolver($doc);
		}
	}

	/**
	 * After a change of the IPv6 default gateway choice: restart the client when its `nogateway` lines change and re-apply the
	 * tunnels, so the dynamic gateways add or drop the default route at once. Never fails the caller; failures are logged.
	 */
	public static function followDefaultGateway(DOMDocument $doc, ?self $service = null): void {
		try {
			if (!self::config($doc)->active() && StfTunnel::fromDocument($doc) === [] && (new StfTunnel())->states() === []) {
				return;
			}
			$service ??= new self(new Dhcp6Client());
			if (self::config($doc)->active()) {
				$service->apply($doc);
			}
			$service->applyTunnels($doc);
		} catch (\Throwable) {
			syslog(LOG_WARNING, 'DHCPv6: the client could not follow the new IPv6 default gateway.');
		}
	}

	/** The interface role of a client device (DHCPv6/SLAAC interfaces only). */
	public static function roleOf(DOMDocument $doc, string $device): ?string {
		foreach (Dhcp6ClientSettings::fromDocument($doc) as $client) {
			if ($client->device === $device) {
				return $client->role;
			}
		}
		return null;
	}

	/** Rewrite /etc/resolv.conf from the saved General Setup and the learned servers (the PPP link owner does the same). */
	public static function refreshResolver(DOMDocument $doc): void {
		try {
			(new \FreeSense\System\GeneralApply())->apply($doc, \FreeSense\System\GeneralSettings::fromDocument($doc), \FreeSense\System\DnsGatewayCatalog::fromDocument($doc));
		} catch (\Throwable) {
			syslog(LOG_WARNING, 'DHCPv6: the resolver configuration could not be rewritten after a lease change.');
		}
	}

	/**
	 * Status for Status > Interfaces, the dashboard and the interface page: per client interface its mode, the delegated
	 * prefixes, DHCPv6 addresses, name servers and router, and per tracking interface the prefix it received.
	 * @return array{running:bool,interfaces:array<string,array<string,mixed>>}
	 */
	public function status(DOMDocument $doc): array {
		$running = $this->client->running();
		$out = [];
		foreach (Dhcp6ClientSettings::fromDocument($doc) as $client) {
			$lease = $running ? $this->leases->read($client->device) : null;
			$out[$client->role] = ['role' => $client->role, 'device' => $client->device, 'mode' => $client->mode,
				'state' => !$running ? 'stopped' : ($lease === null ? 'waiting' : strtolower($lease['reason'])),
				'addresses' => $lease['addresses'] ?? [], 'prefixes' => $lease['prefixes'] ?? [], 'dns' => $lease['dns'] ?? [],
				'router' => $lease['router'] ?? null, 'updated' => $lease['time'] ?? null];
			foreach ($client->trackers as $tracker) {
				// dhcpcd removes the tracked /64 when the WAN loses its delegation without a DELEGATED6 call on the LAN.
				$track = $running && ($lease['prefixes'] ?? []) !== [] ? $this->leases->read($tracker['device']) : null;
				$out[$tracker['role']] = ['role' => $tracker['role'], 'device' => $tracker['device'], 'mode' => 'track6', 'tracks' => $client->role,
					'state' => !$running ? 'stopped' : (($track['delegated'] ?? null) === null ? 'waiting' : 'delegated'),
					'delegated' => $track['delegated'] ?? null, 'updated' => $track['time'] ?? null];
			}
		}
		return ['running' => $running, 'interfaces' => $out];
	}
}
