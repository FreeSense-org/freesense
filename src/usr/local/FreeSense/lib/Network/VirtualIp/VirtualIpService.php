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
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\PolicyActivation;
use InvalidArgumentException;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/** Perform additions and withdrawals only under the configuration writer lock. */
final readonly class VirtualIpService {
	/** Boot id of the boot whose CARP addresses wait for the firewall; resume() puts them on once it is loaded. */
	private const string DEFERRED = '/carp-deferred';
	private VirtualIpReceipt $receipt;
	private Closure $permit;

	/** @param ?Closure(DOMDocument): void $permit throws unless the loaded firewall passes CARP (PolicyActivation::admitCarp) */
	public function __construct(private ConfigurationStore $store, private SnapshotCollector $interfaces = new SnapshotCollector(),
		private Closure $command = CommandOutput::read(...), private Closure $boot = VirtualIpReceipt::boot(...), ?Closure $permit = null) {
		$this->receipt = new VirtualIpReceipt($store->directory);
		$this->permit = $permit ?? static fn(DOMDocument $doc) => PolicyActivation::forStore($store)->admitCarp($doc);
	}

	public static function digest(array $target): string {
		return hash('sha256', "freesense-ip-alias-generation-v1\n" . json_encode($target, JSON_THROW_ON_ERROR));
	}

	public function status(): array {
		$record = $this->receipt->read();
		return ['active'=>self::digest($record['active']), 'addresses'=>array_values($record['active']), 'can_rollback'=>$record['previous'] !== null];
	}

	/** The CARP parameters change in place; everything else describes the binding of the address. */
	private static function binding(array $link): array {
		return array_diff_key($link, ['advbase' => true, 'advskew' => true, 'key' => true, 'hardware' => true]);
	}

	private static function validate(DOMDocument $doc, array $links): void {
		foreach ($links as $id => $link) {
			$row = ['id' => (string)$id, 'role' => $link['role'], 'address' => $link['address']]
				+ (isset($link['bits']) ? ['subnet_bits' => (string)$link['bits']] : []);
			$approved = VirtualIp::fromFields($row)->bind($doc) + (isset($link['vhid']) ? ['vhid' => $link['vhid']] : []);
			$expected = self::binding($link);
			ksort($approved);
			ksort($expected);
			if ($approved !== $expected) throw new DomainException('A virtual IP requires its originally approved interface and address.');
		}
	}

	/** CARP passwords by identifier, read from the saved list when an address is configured. */
	private static function passwords(DOMDocument $doc): array {
		return array_column(array_filter(VirtualIps::entries($doc), static fn(array $row): bool => isset($row['password'])), 'password', 'id');
	}

	/** Set the VHID group of a CARP address; the module and preemption (1.2 interfaces_sync_setup) come first. */
	private function carp(array $link, string $password): void {
		foreach ([['/sbin/kldload', '-n', 'carp'], ['/sbin/sysctl', 'net.inet.carp.preempt=1', 'net.inet.carp.log=1']] as $argv) {
			if (($this->command)($argv)->exitCode !== 0) throw new RuntimeException('The kernel could not enable CARP.');
		}
		$arguments = ['/sbin/ifconfig', $link['device'], 'vhid', (string)$link['vhid'], 'advskew', (string)$link['advskew'],
			'advbase', (string)$link['advbase']];
		array_push($arguments, 'pass', str_replace(' ', '', $password));
		if (($this->command)($arguments)->exitCode !== 0) throw new RuntimeException('The kernel refused the CARP VHID settings.');
	}

	/** "Temporarily disable CARP": the CARP addresses and the aliases on them leave until CARP is enabled again or a reboot. */
	public function withdrawCarp(): void {
		$record = $this->current(($this->boot)());
		$shared = array_filter($record['owned'], static fn(array $link): bool => isset($link['vhid']));
		uasort($shared, static fn(array $first, array $second): int => (int)isset($first['advskew']) <=> (int)isset($second['advskew']));
		foreach ($shared as $id => $link) {
			if (self::locations($this->interfaces->collect()->devices, $link['address']) !== []) $this->change($link, false);
			unset($record['owned'][$id]);
			$this->receipt->save($record);
		}
	}

	/** Put the confirmed addresses back (after CARP was disabled, or a device they sit on was rebuilt). */
	public function restore(DOMDocument $doc): void {
		$record = $this->current(($this->boot)());
		if ($record['active'] === []) return;
		$this->reconcile($doc, $record, $record['active']);
		$this->receipt->save($record);
	}

	/** The kernel dropped every address on a rebuilt device: forget that they were there and put the confirmed ones back. */
	public function rebuilt(DOMDocument $doc, array $devices): void {
		$record = $this->current(($this->boot)());
		$on = static fn(array $link): bool => in_array($link['device'], $devices, true);
		$lost = array_filter($record['active'], $on);
		if ($lost === []) return;
		$record['owned'] = array_filter($record['owned'], static fn(array $link): bool => !$on($link));
		$this->receipt->save($record);
		$this->reconcile($doc, $record, array_intersect_key($record['active'], $record['owned']) + $lost);
		$this->receipt->save($record);
	}

	/**
	 * CARP maintenance mode (Status > CARP): every CARP address advertises with the highest skew until it is left again.
	 * The configuration already holds the new mode; the addresses stay and only their advertisement changes.
	 */
	public function maintenance(DOMDocument $doc): array {
		$record = $this->current(($this->boot)());
		$passwords = self::passwords($doc);
		$wanted = VirtualIps::approvedLinks($doc, VirtualIps::entries($doc));
		if (array_any($record['active'], static fn(array $link, string|int $id): bool => isset($link['advskew'], $wanted[$id]))) ($this->permit)($doc);
		foreach ($record['active'] as $id => $link) {
			if (!isset($link['advskew'], $wanted[$id])) continue;
			$link['advskew'] = $wanted[$id]['advskew'];
			$this->carp($link, $passwords[$id] ?? '');
			$record['active'][$id] = $link;
			if (isset($record['owned'][$id])) $record['owned'][$id]['advskew'] = $link['advskew'];
			$this->receipt->save($record);
		}
		return $this->status();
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
		} catch (ActivationConflict $refused) {
			// The firewall gate refuses before any native change, so there is nothing to compensate.
			throw $refused;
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

	/**
	 * IPv4 addresses precede PF replay. The static IPv6 service prepares its /64 before the IPv6 phase. While the firewall
	 * cannot pass CARP yet, the other addresses are configured, the CARP ones are left for resume() and this fails.
	 */
	public function start(DOMDocument $doc, int $family): array {
		$initial = $this->receipt->read();
		if ($family === 4) $arp = $this->proxyArp($doc);
		$extra = isset($arp) ? ['proxyArp' => $arp] : [];
		$selected = static fn(array $link): bool => (str_contains($link['address'], ':') ? 6 : 4) === $family;
		// Nothing was ever applied (an imported configuration): the saved list is put into effect, as 1.2 did at boot.
		$never = !$initial['active'] && !$initial['owned'] && $initial['previous'] === null;
		if (!$never && !$initial['active'] && !$initial['owned']) return $this->status() + $extra;
		$target = $never ? array_filter(VirtualIps::approvedLinks($doc, VirtualIps::entries($doc)), $selected) : [];
		if ($never && $target === []) return $this->status() + $extra;
		$record = $this->current(($this->boot)());
		if (!$never) {
			$target = array_filter($record['active'], $selected);
			self::validate($doc, $target);
		}
		$refused = null;
		$ready = $target;
		$shared = array_filter(array_diff_key($target, $record['owned']), static fn(array $link): bool => isset($link['vhid']));
		if ($shared !== []) {
			try {
				($this->permit)($doc);
			} catch (DomainException | InvalidArgumentException | RuntimeException $error) {
				$refused = $error;
				$ready = array_diff_key($target, $shared);
				PrivateFile::replace($this->store->directory . self::DEFERRED, ($this->boot)());
			}
		}
		$this->reconcile($doc, $record, $ready, $family);
		if ($never) $record['active'] = $record['active'] + $target;
		$this->receipt->save($record);
		if ($refused !== null) {
			throw new ActivationConflict('The CARP addresses wait for the firewall: ' . $refused->getMessage(), previous: $refused);
		}
		return $this->status() + $extra;
	}

	/** Put on the CARP addresses boot had to leave off, once the firewall is loaded (freesense-routing guard). */
	public function resume(DOMDocument $doc): bool {
		$marker = $this->store->directory . self::DEFERRED;
		clearstatcache(true, $marker);
		if (!is_file($marker) || file_get_contents($marker) !== ($this->boot)()) return false;
		$record = $this->current(($this->boot)());
		$missing = array_filter(array_diff_key($record['active'], $record['owned']), static fn(array $link): bool => isset($link['vhid']));
		if ($missing !== []) {
			self::validate($doc, $missing);
			$this->reconcile($doc, $record, array_intersect_key($record['active'], $record['owned']) + $missing);
			$this->receipt->save($record);
		}
		unlink($marker);
		return $missing !== [];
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
		if ($device === 'lo0') return;
		InterfaceBinding::requireLinkFlags($devices, $device);
		if ($link['primary'] === '') return;
		foreach ($devices[$device][str_contains($link['address'], ':') ? 'inet6' : 'inet'] ?? [] as $entry) {
			if ($entry['address'] === $link['primary'] && $entry['prefix'] === $link['prefix']) return;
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
			$keep = isset($target[$id]) && self::binding($target[$id]) === self::binding($link);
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
		// Before the first native change: no VHID without the firewall pass for its advertisements.
		if (array_any($target, static fn(array $link, string|int $id): bool => isset($link['vhid'])
			&& (!isset($owned[$id]) || $owned[$id] !== $link || array_key_exists($id, $remove)))) ($this->permit)($doc);
		$passwords = self::passwords($doc);
		// A CARP address configures the VHID that IP Aliases on it join.
		uasort($target, static fn(array $first, array $second): int => (int)isset($second['advskew']) <=> (int)isset($first['advskew']));
		foreach ($target as $id => $link) {
			self::primary($snapshot, $link);
			if (isset($owned[$id]) && self::binding($owned[$id]) === self::binding($link) && !array_key_exists($id, $remove)) {
				if ($owned[$id] !== $link && isset($link['advskew'])) {
					$this->carp($link, $passwords[$id] ?? '');
					$record['owned'][$id] = $link + ['hardware' => $record['owned'][$id]['hardware']];
					$this->receipt->save($record);
				}
				continue;
			}
			$found = self::locations($snapshot, $link['address']);
			if ($found && !array_any($remove, static fn(?array $old): bool => $old !== null && $old['address'] === $link['address'])) {
				throw new DomainException('The virtual IP already belongs to another native address owner.');
			}
			$add[$id] = $link;
		}
		// Aliases leave before the CARP address whose VHID they share.
		uksort($remove, static fn(string|int $first, string|int $second): int => (int)isset($record['owned'][$first]['advskew']) <=> (int)isset($record['owned'][$second]['advskew']));
		foreach ($remove as $id => $link) {
			if ($link !== null) $this->change($record['owned'][$id], false);
			unset($record['owned'][$id]);
			$this->receipt->save($record);
		}
		foreach ($add as $id => $link) {
			$ownership = $link + ['hardware'=>$snapshot[$link['device']]['mac'] ?? null];
			if (isset($ownership['advskew'])) $this->carp($ownership, $passwords[$id] ?? '');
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
		$cidr = $address . '/' . ($link['bits'] ?? ($family === 'inet6' ? 128 : 32));
		$vhid = $add && isset($link['vhid']) ? ['vhid', (string)$link['vhid']] : [];
		$result = ($this->command)(['/sbin/ifconfig',$device,$family,$add ? $cidr : $address,$add ? 'alias' : '-alias', ...$vhid]);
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
