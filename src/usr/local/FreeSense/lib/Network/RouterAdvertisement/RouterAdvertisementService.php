<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\RouterAdvertisement;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\Ipv6Runtime;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\Routing\IpForwarding;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Automatic\RouterAdvertisementPermit;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\System\Networking\NetworkingSettings;
use RuntimeException;
use Throwable;

/** Start the local advertiser only for the reviewed settings, verified IPv6 route and physical LAN. */
final readonly class RouterAdvertisementService {
	private function __construct(private ConfigurationStore $store, private PolicyActivation $firewall) {}

	public static function forStore(ConfigurationStore $store): self {
		return new self($store, PolicyActivation::forStore($store));
	}

	private static function requirePath(DOMDocument $doc, RouterAdvertisementPermit $permit): void {
		$permit->requireAssignments($doc);
		$devices = (new SnapshotCollector())->collect()->devices;
		$permit->requireSource($devices);
		$static = false;
		foreach ($permit->links() as $link) {
			if ($link['network'] !== RouterAdvertisement::TRACKED) {
				$static = true;
				continue;
			}
			// A tracking interface: dhcpcd owns its address. Advertise only while forwarding is on and it holds a delegated /64.
			if (!(new IpForwarding(family: 6))->enabled()) {
				throw new DomainException('Enable IPv6 forwarding before advertising a tracked prefix.');
			}
			$held = array_filter($devices[$link['device']]['inet6'] ?? [], static fn(array $entry): bool => ($entry['scope'] ?? '') !== 'link'
				&& ($entry['prefix'] ?? null) === 64 && array_intersect($entry['flags'] ?? [], ['tentative', 'duplicated', 'detached']) === []);
			if ($held === []) {
				throw new DomainException('The tracking interface ' . $link['device'] . ' has no delegated /64 yet.');
			}
		}
		if ($static) {
			$routing = StaticIpv6::fromDocument($doc) ?? throw new DomainException('Configure static IPv6 routing first.');
			if (!(new IpForwarding(family: 6))->enabled()) {
				throw new DomainException('Enable the confirmed static IPv6 router before advertising its LAN.');
			}
			(new Ipv6Runtime())->verify($routing);
		}
	}

	/** The Apply step covers every interface (one radvd.conf); its revision is RouterAdvertisements::revision(). */
	private static function revision(DOMDocument $doc, string $revision): RouterAdvertisements {
		if (!hash_equals(RouterAdvertisements::revision($doc), $revision)) {
			throw new DomainException('The advertisement settings changed. Refresh before applying.');
		}
		return RouterAdvertisements::fromDocument($doc);
	}

	/** Disable is always available to an authorized caller, including after a routing or firewall failure. */
	public function apply(string $revision, ?callable $authorize = null): array {
		$stopped = $this->store->withLockedDocument(static function (DOMDocument $doc) use ($authorize, $revision): bool {
			if ($authorize !== null) {
				$authorize($doc);
			}
			if (!self::revision($doc, $revision)->empty()) {
				return false;
			}
			(new RouterAdvertisementDaemon())->stop();
			return true;
		});
		if ($stopped) {
			return ['running' => false, 'state' => 'stopped'];
		}
		return $this->firewall->withActive(static function (DOMDocument $doc, SavedCandidate $candidate) use ($revision): array {
			self::revision($doc, $revision);
			$expected = RouterAdvertisementPermit::fromDocument($doc);
			if ($expected === null || $expected->input !== $candidate->advertisement?->input) {
				throw new ActivationConflict('Review and confirm the firewall permission for these LAN advertisement settings.');
			}
			self::requirePath($doc, $expected);
			(new RouterAdvertisementDaemon(debug: NetworkingSettings::fromDocument($doc)->flag('radvddebug')))->apply(RouterAdvertisements::fromDocument($doc));
			return ['running' => true, 'state' => 'running'];
		}, $authorize);
	}

	public function status(): array {
		if (PHP_OS !== 'FreeBSD') {
			return ['state' => 'unavailable', 'running' => false];
		}
		if (!is_dir('/var/run/freesense-ra')) {
			return ['state' => 'stopped', 'running' => false];
		}
		try {
			$daemon = new RouterAdvertisementDaemon();
			$instance = $daemon->instance();
			if ($instance === null) {
				return ['state' => 'stopped', 'running' => false];
			}
			$daemon->requireOwner($instance['pid']);
			$ready = $instance['guard'] && $this->authorizedInstance($instance['digest']);
		} catch (Throwable) {
			$ready = false;
		}
		return ['state' => $ready ? 'running' : 'unavailable', 'running' => $ready];
	}

	private function authorizedInstance(string $digest): bool {
		return $this->firewall->withActive(static function (DOMDocument $doc, SavedCandidate $candidate) use ($digest): bool {
			$permit = $candidate->advertisement;
			if ($permit === null || $permit->input['configuration'] !== $digest) {
				return false;
			}
			self::requirePath($doc, $permit);
			return true;
		});
	}

	public function watch(): void {
		$daemon = new RouterAdvertisementDaemon();
		if (!$daemon->isObserver()) {
			throw new RuntimeException('The router advertisement supervisor must start the observer.');
		}
		$instance = null;
		while ($daemon->isObserver()) {
			try {
				$instance = $daemon->instance();
				if ($instance === null) {
					sleep(5);
					continue;
				}
				$daemon->requireOwner($instance['pid']);
				$ready = $this->authorizedInstance($instance['digest']);
			} catch (Throwable) {
				$daemon->stopForObserver();
				syslog(LOG_NOTICE, 'Stopped LAN router advertisements after losing native ownership or IPv6 readiness.');
				sleep(5);
				continue;
			}
			if (!$ready) {
				$daemon->withdraw($instance['pid'], $instance['digest']);
				syslog(LOG_NOTICE, 'Stopped LAN router advertisements after the approved IPv6 path became unavailable.');
			}
			sleep(5);
		}
		if ($instance !== null) {
			$daemon->withdraw($instance['pid'], $instance['digest']);
		}
	}
}
