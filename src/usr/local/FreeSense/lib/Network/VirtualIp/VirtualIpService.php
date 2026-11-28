<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use Closure;
use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/** Perform additions and withdrawals only under the configuration writer lock. */
final readonly class VirtualIpService {
	private VirtualIpReceipt $receipt;
	public function __construct(private ConfigurationStore $store, private SnapshotCollector $interfaces = new SnapshotCollector(),
		private Closure $command = CommandOutput::read(...), private Closure $boot = VirtualIpReceipt::boot(...)) {
		$this->receipt = new VirtualIpReceipt($store->directory);
	}

	public static function digest(array $target): string {
		return hash('sha256', "freesense-ip-alias-generation-v1\n" . json_encode($target, JSON_THROW_ON_ERROR));
	}

	public function status(): array {
		$record = $this->receipt->read();
		return ['active'=>self::digest($record['active']), 'addresses'=>array_values($record['active']), 'can_rollback'=>$record['previous'] !== null];
	}

	private static function validate(DOMDocument $doc, array $links): void {
		$rows = [];
		foreach ($links as $id => $link) {
			$rows[] = ['id'=>$id,'role'=>$link['role'],'address'=>$link['address']];
		}
		if (VirtualIps::approvedLinks($doc, $rows) !== $links) throw new DomainException('A virtual IP requires its originally approved static interface and subnet.');
	}

	private function current(string $boot): array {
		$record = $this->receipt->read();
		if ($record['boot'] !== $boot) {
			$record['boot'] = $boot;
			$record['owned'] = [];
		}
		return $record;
	}

	public function apply(DOMDocument $doc, string $revision, bool $rollback = false): array {
		$record = $this->current(($this->boot)());
		if ($rollback) {
			if ($revision !== self::digest($record['active']) || $record['previous'] === null) throw new DomainException('This virtual IP generation cannot be rolled back.');
			$target = $record['previous'];
		} else {
			$draft = VirtualIps::draft($doc);
			if ($revision !== $draft['revision']) throw new DomainException('The virtual IP draft changed.');
			$target = VirtualIps::approvedLinks($doc, $draft['addresses']);
		}
		self::validate($doc, $target);
		$old = $record['active'];
		if ($old !== $target) {
			$journal = (new ActivationJournal($this->store->directory))->read();
			foreach ([$journal['current'], $journal['pending']['target'] ?? null] as $generation) {
				$candidate = $generation['candidate'] ?? null;
				if ($candidate === null) continue;
				VirtualIps::requireNatTargets($target, $candidate->forwards?->input['entries'] ?? [], $candidate->oneToOne);
				foreach ($candidate->forwards?->input['public_vips'] ?? [] as $id => $address) {
					if (($target[$id]['address'] ?? null) !== $address || $target[$id] !== ($old[$id] ?? null)) {
						throw new DomainException('A confirmed or pending PF generation still uses this WAN virtual IP.');
					}
				}
			}
		}
		try {
			$this->reconcile($doc, $record, $target);
			if ($target !== $old) {
				$record['previous'] = $old;
				$record['active'] = $target;
				$this->receipt->save($record);
			}
		} catch (Throwable $failure) {
			// A foreign address or ambiguous native result must fail closed while the previous generation stays authoritative.
			$this->reconcile($doc, $record, $old);
			throw $failure;
		}
		return $this->status() + ['proxyArp' => $this->proxyArp($doc)];
	}

	/** Proxy ARP virtual IPs (choparp) follow the saved list; they hold no interface address, so they need no receipt. */
	private function proxyArp(DOMDocument $doc): array {
		return (new ProxyArp($this->command))->reconcile(VirtualIps::proxyArp($doc));
	}

	/** IPv4 addresses precede PF replay. The static IPv6 service prepares its /64 before the IPv6 phase. */
	public function start(DOMDocument $doc, int $family): array {
		$initial = $this->receipt->read();
		if ($family === 4) $arp = $this->proxyArp($doc);
		if (!$initial['active'] && !$initial['owned']) return $this->status() + (isset($arp) ? ['proxyArp' => $arp] : []);
		$record = $this->current(($this->boot)());
		$selected = static fn(array $link): bool => (str_contains($link['address'], ':') ? 6 : 4) === $family;
		$target = array_filter($record['active'], $selected);
		self::validate($doc, $target);
		$this->reconcile($doc, $record, $target, $family);
		return $this->status() + (isset($arp) ? ['proxyArp' => $arp] : []);
	}

	public static function locations(array $devices, string $address): array {
		$result = [];
		$key = str_contains($address, ':') ? 'inet6' : 'inet';
		foreach ($devices as $device => $nic) {
			foreach ($nic[$key] ?? [] as $entry) {
				if ($entry['address'] === $address) $result[] = [$device, $entry];
			}
		}
		return $result;
	}

	private static function primary(array $devices, array $link): void {
		$device = $link['device'];
		InterfaceBinding::requireLinkFlags($devices, $device);
		if (str_contains($link['address'], ':')) {
			foreach ($devices[$device]['inet6'] ?? [] as $entry) {
				if ($entry['address'] === $link['primary'] && $entry['prefix'] === 64 && $entry['flags'] === []) return;
			}
		} elseif (($devices[$device]['inet'][0] ?? null) === ['address'=>$link['primary'], 'prefix'=>$link['prefix']]) {
			return;
		}
		throw new DomainException('The live primary address differs from the approved virtual IP binding.');
	}

	private function reconcile(DOMDocument $doc, array &$record, array $target, ?int $family = null): void {
		$snapshot = $this->interfaces->collect()->devices;
		$remove = $add = [];
		$owned = array_map(static fn(array $link): array => array_diff_key($link, ['hardware'=>true]), $record['owned']);
		foreach ($owned as $id => $link) {
			if ($family !== null && (str_contains($link['address'], ':') ? 6 : 4) !== $family) continue;
			$found = self::locations($snapshot, $link['address']);
			$keep = ($target[$id] ?? null) === $link;
			if (($found || $keep) && !VirtualIpReceipt::sameInterface($record['owned'][$id], $snapshot)) {
				throw new DomainException('The virtual IP now belongs to a different native interface.');
			}
			if ($found && (count($found) !== 1 || !VirtualIpReceipt::recognizes([$link], $found[0][0], $found[0][1], !$keep))) {
				throw new DomainException('A previously owned virtual IP has changed device, prefix or native owner.');
			}
			if (!$keep || !$found) {
				if ($found) {
					self::primary($snapshot, $link);
					// Never remove a tuple promoted to a configured primary by a newer configuration.
					foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/*[self::ipaddr or self::ipaddrv6]') as $primary) {
						$literal = IpLiteral::parse($primary->textContent);
						if ($literal !== null && $literal->prefix === null && inet_pton($primary->textContent) === inet_pton($link['address'])) {
							throw new DomainException('The address to withdraw is now configured as a primary address.');
						}
					}
				}
				$remove[$id] = $found ? $link : null;
			}
		}
		foreach ($target as $id => $link) {
			self::primary($snapshot, $link);
			if (($owned[$id] ?? null) === $link && !array_key_exists($id, $remove)) continue;
			$found = self::locations($snapshot, $link['address']);
			if ($found && !array_any($remove, static fn(?array $old): bool => $old !== null && $old['address'] === $link['address'])) {
				throw new DomainException('The virtual IP already belongs to another native address owner.');
			}
			$add[$id] = $link;
		}
		foreach ($remove as $id => $link) {
			if ($link !== null) $this->change($record['owned'][$id], false);
			unset($record['owned'][$id]);
			$this->receipt->save($record);
		}
		foreach ($add as $id => $link) {
			$ownership = $link + ['hardware'=>$snapshot[$link['device']]['mac'] ?? null];
			$this->change($ownership, true);
			$record['owned'][$id] = $ownership;
			$this->receipt->save($record);
			$this->waitReady($link);
		}
	}

	private function change(array $link, bool $add): void {
		$family = str_contains($link['address'], ':') ? 'inet6' : 'inet';
		$address = $link['address'];
		$device = $link['device'];
		$before = $this->interfaces->collect()->devices;
		self::primary($before, $link);
		if (!VirtualIpReceipt::sameInterface($link, $before)) throw new DomainException('The selected native interface changed before applying the address.');
		$found = self::locations($before, $address);
		if ($add ? (bool)$found : (count($found) !== 1 || !VirtualIpReceipt::recognizes([$link], $found[0][0], $found[0][1], true))) {
			throw new DomainException('The address changed before the requested operation.');
		}
		$cidr = $address . ($family === 'inet6' ? '/128' : '/32');
		$result = ($this->command)(['/sbin/ifconfig',$device,$family,$add ? $cidr : $address,$add ? 'alias' : '-alias']);
		if ($result->exitCode !== 0) throw new RuntimeException('The kernel refused the virtual IP change.');
		if (!$add && self::locations($this->interfaces->collect()->devices, $address)) throw new RuntimeException('The address withdrawal could not be confirmed.');
	}

	private function waitReady(array $link): void {
		for ($attempt = 0; $attempt < 40; $attempt++) {
			$found = self::locations($this->interfaces->collect()->devices, $link['address']);
			if (count($found) === 1 && VirtualIpReceipt::recognizes([$link], $found[0][0], $found[0][1])) return;
			if (count($found) !== 1 || $found[0][0] !== $link['device'] || ($found[0][1]['flags'] ?? []) !== ['tentative']) break;
			usleep(100000);
		}
		throw new RuntimeException('The applied virtual IP did not pass native address and duplicate-address checks.');
	}
}
