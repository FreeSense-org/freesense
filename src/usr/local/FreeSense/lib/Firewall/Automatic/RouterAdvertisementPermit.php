<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use DomainException;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisements;
use FreeSense\Network\Interfaces\StaticIpv6;
use InvalidArgumentException;

/**
 * Scoped, stateless RS and RA grants for the reviewed local advertising service, one link per approved interface. A single link keeps
 * the flat input {device, network, source, configuration} of earlier approvals; several links are {links: [...], configuration}.
 * `configuration` is the digest of the combined radvd.conf the daemon must run.
 */
final readonly class RouterAdvertisementPermit {
	public const int MAX_LINKS = 32;

	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$all = RouterAdvertisements::fromDocument($doc);
		if ($all->empty()) {
			return null;
		}
		$links = [];
		foreach ($all->enabled as $settings) {
			$settings->requireBinding($doc);
			$links[] = ['device' => $settings->device, 'network' => $settings->network, 'source' => $settings->source];
		}
		$configuration = hash('sha256', $all->render());
		return self::fromInput(count($links) === 1 ? $links[0] + ['configuration' => $configuration] : ['links' => $links, 'configuration' => $configuration]);
	}

	public static function fromInput(mixed $value): self {
		if (!is_array($value) || !is_string($value['configuration'] ?? null) || !preg_match('/\A[0-9a-f]{64}\z/', $value['configuration'])) {
			throw new InvalidArgumentException('Invalid confirmed router advertisement permission.');
		}
		if (array_key_exists('links', $value)) {
			if (count($value) !== 2 || !is_array($value['links']) || !array_is_list($value['links']) || count($value['links']) < 2
				|| count($value['links']) > self::MAX_LINKS) {
				throw new InvalidArgumentException('Invalid confirmed router advertisement permission.');
			}
			$links = array_map(self::link(...), $value['links']);
			if (count(array_unique(array_column($links, 'device'))) !== count($links)) {
				throw new InvalidArgumentException('Each advertising interface may be approved once.');
			}
			return new self(['links' => $links, 'configuration' => $value['configuration']]);
		}
		if (count($value) !== 4) {
			throw new InvalidArgumentException('Invalid confirmed router advertisement permission.');
		}
		return new self(self::link(array_diff_key($value, ['configuration' => true])) + ['configuration' => $value['configuration']]);
	}

	private static function link(mixed $value): array {
		if (!is_array($value) || count($value) !== 3 || !is_string($value['device'] ?? null) || !is_string($value['network'] ?? null)
			|| !is_string($value['source'] ?? null)) {
			throw new InvalidArgumentException('Invalid confirmed router advertisement link.');
		}
		['device' => $device, 'network' => $network, 'source' => $source] = $value;
		RouterAdvertisement::validateLink($device, $network, $source);
		return compact('device', 'network', 'source');
	}

	/** @return list<array{device:string,network:string,source:string}> */
	public function links(): array {
		return $this->input['links'] ?? [array_diff_key($this->input, ['configuration' => true])];
	}

	/** The LAN link follows the confirmed Neighbor Discovery /64; another interface may only advertise a tracked (delegated) prefix. */
	public function requirePolicyLinks(?string $lan, ?NeighborDiscovery $nd): void {
		foreach ($this->links() as $link) {
			if ($link['device'] === $lan) {
				$confirmed = $nd?->input()['lan'] ?? null;
				if ($confirmed !== ['device' => $lan, 'network' => $link['network']]) {
					throw new InvalidArgumentException('Router advertisements require the same LAN and /64 as confirmed Neighbor Discovery.');
				}
			} elseif ($link['network'] !== RouterAdvertisement::TRACKED) {
				throw new InvalidArgumentException('Router advertisements on an OPT interface need a tracked IPv6 prefix.');
			}
		}
	}

	/** A saved DNS/priority change needs review for use, but the live link still owns the previous policy. */
	public function requireAssignments(DOMDocument $doc): void {
		$roles = [];
		foreach (RouterAdvertisements::fromDocument($doc)->enabled as $settings) {
			$roles[(string)$settings->device] = $settings->role;
		}
		foreach ($this->links() as $link) {
			$role = $roles[$link['device']] ?? null;
			if ($role === null) {
				throw new DomainException('An approved router advertisement interface is no longer configured.');
			}
			if ($link['network'] === RouterAdvertisement::TRACKED) {
				if (RouterAdvertisement::trackedRole($doc, $role) !== $link['device']) {
					throw new DomainException('The approved router advertisement interface no longer tracks a WAN prefix.');
				}
				continue;
			}
			$static = StaticIpv6::fromDocument($doc);
			if ($role !== 'lan' || $static === null || $static->lanDevice !== $link['device'] || StaticIpv6::network($static->lan) !== $link['network']) {
				throw new DomainException('The approved router advertisement LAN or static prefix changed.');
			}
		}
	}

	public function requireSource(array $devices): void {
		foreach ($this->links() as $link) {
			if (RouterAdvertisement::sourceFromDevices($devices, $link['device']) !== $link['source']) {
				throw new DomainException('The link-local address of ' . $link['device'] . ' differs from its approved advertisement source.');
			}
		}
	}

	public function render(DefaultRuleLogging $logging = new DefaultRuleLogging()): string {
		$log = $logging->passModifier();
		// PF labels have 63 usable bytes. Encode all 256 approval bits in a 43-character identifier.
		$label = ' label "fs12_ra_' . rtrim(strtr(base64_encode(hex2bin($this->input['configuration'])), '+/', '-_'), '=') . '"';
		$lines = [];
		foreach ($this->links() as ['device' => $device, 'network' => $prefix, 'source' => $source]) {
			if ($prefix === RouterAdvertisement::TRACKED) {
				$prefix = "($device:network)";
			}
			$lines[] = "block drop in quick on ! $device inet6 proto ipv6-icmp from $source to any icmp6-type routeradv";
			foreach (['::', 'fe80::/10', $prefix] as $peer) {
				$lines[] = "pass in$log quick on $device inet6 proto ipv6-icmp from $peer to ff02::2 icmp6-type routersol no state$label";
			}
			foreach (['ff02::1', 'fe80::/10', $prefix] as $peer) {
				$lines[] = "pass out$log quick on $device inet6 proto ipv6-icmp from $source to $peer icmp6-type routeradv no state$label";
			}
			// These messages belong to the local advertising service. An ordinary broad transit pass cannot relay them.
			foreach (['in', 'out'] as $direction) {
				foreach (['routersol', 'routeradv'] as $type) {
					$lines[] = "block drop $direction quick on $device inet6 proto ipv6-icmp all icmp6-type $type";
				}
			}
		}
		return implode("\n", $lines) . "\n";
	}
}
