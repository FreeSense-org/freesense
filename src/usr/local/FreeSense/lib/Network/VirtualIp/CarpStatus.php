<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use Closure;
use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/** Live CARP facts: the state of each VHID, whether CARP is enabled, the demotion counter and the state sync host IDs. */
final readonly class CarpStatus {
	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	private function read(array $argv): string {
		try {
			$result = ($this->command)($argv);
		} catch (RuntimeException) {
			return '';
		}
		return $result->exitCode === 0 ? $result->stdout : '';
	}

	/** @return array<int,string> VHID => MASTER, BACKUP or INIT on one device */
	public function states(string $device): array {
		return self::roles($this->read(['/sbin/ifconfig', $device]));
	}

	private static function roles(string $output): array {
		preg_match_all('/^\s*carp: (MASTER|BACKUP|INIT) vhid ([0-9]{1,3})\b/m', $output, $matches, PREG_SET_ORDER);
		$states = [];
		foreach ($matches as $match) {
			$states[(int)$match[2]] = $match[1];
		}
		return $states;
	}

	/** Read configured CARP addresses and report only their verified live binding and role. */
	public function observedBindings(DOMDocument $doc): array {
		$observed = [];
		$interfaces = [];
		$vips = array_column(VirtualIps::entries($doc), null, 'id');
		foreach ($vips as $vip) {
			$carrier = $vip;
			if (($vip['mode'] ?? 'ipalias') === 'ipalias') {
				$carrier = $vips[VirtualIp::parentId($vip['role']) ?? ''] ?? [];
			}
			if (($carrier['mode'] ?? null) !== 'carp') continue;
			$address = inet_ntop(inet_pton($vip['address']));
			$key = $carrier['vhid'].'@'.$address;
			$observed[$key] = 'unavailable';
			try {
				$device = InterfaceBinding::forRole($doc, $carrier['role'])->device;
			} catch (InvalidArgumentException) {
				continue;
			}
			if (!isset($interfaces[$device])) {
				$output = $this->read(['/sbin/ifconfig', $device]);
				$interfaces[$device] = self::bindings($output, $device);
			}
			$live = $interfaces[$device];
			if ($live !== false) $observed[$key] = $live[$key] ?? 'missing';
		}
		if ($observed === []) return [];
		$enabled = trim($this->read(['/sbin/sysctl', '-n', 'net.inet.carp.allow']));
		ksort($observed);
		return match ($enabled) {
			'1' => $observed,
			'0' => array_fill_keys(array_keys($observed), 'disabled'),
			default => array_fill_keys(array_keys($observed), 'unavailable')
		};
	}

	/** Match the address line and CARP role from one ifconfig snapshot. */
	private static function bindings(string $output, string $device): array|false {
		if (!str_starts_with($output, $device.': flags=')) return false;
		$roles = self::roles($output);
		$rows = [];
		preg_match_all('/^[ \t]+inet6? ([0-9a-f:.]+)(?:%\S+)?[ \t]+[^\n]*?\bvhid ([0-9]{1,3})\b/im', $output, $addresses, PREG_SET_ORDER);
		foreach ($addresses as [, $address, $vhid]) {
			if (filter_var($address, FILTER_VALIDATE_IP) === false) continue;
			$rows[$vhid.'@'.inet_ntop(inet_pton($address))] = $roles[(int)$vhid] ?? 'missing';
		}
		return $rows;
	}

	/** Whether any interface of the running system has a VHID: its advertisements need the firewall pass. */
	public function configured(): bool {
		return preg_match('/^\s*carp: \S+ vhid [0-9]/m', $this->read(['/sbin/ifconfig', '-a'])) === 1;
	}

	/**
	 * The state of the CARP address a service is bound to: `_vip<id>`, or `role|address` as OpenVPN saves it.
	 * Null when the selection is not a CARP address (or an alias on one).
	 */
	public function stateOf(DOMDocument $doc, string $selection): ?string {
		$rows = array_column(VirtualIps::entries($doc), null, 'id');
		$id = VirtualIp::parentId($selection);
		if ($id === null && str_contains($selection, '|')) {
			$address = explode('|', $selection, 2)[1];
			$id = array_find_key($rows, static fn(array $row): bool => $row['address'] === $address);
		}
		$row = $id === null ? null : ($rows[$id] ?? null);
		if ($row !== null && ($parent = VirtualIp::parentId($row['role'])) !== null) {
			$row = $rows[$parent] ?? null;
		}
		if ($row === null || ($row['mode'] ?? '') !== 'carp') {
			return null;
		}
		try {
			$device = InterfaceBinding::forRole($doc, $row['role'])->device;
		} catch (InvalidArgumentException) {
			return 'INIT';
		}
		return $this->states($device)[(int)$row['vhid']] ?? 'INIT';
	}

	/** A service bound to a CARP address that this node does not hold must not run. */
	public function standby(DOMDocument $doc, string $selection): bool {
		$state = $this->stateOf($doc, $selection);
		return $state !== null && $state !== 'MASTER';
	}

	public function enabled(): bool {
		return trim($this->read(['/sbin/sysctl', '-n', 'net.inet.carp.allow'])) !== '0';
	}

	public function demotion(): int {
		return (int)trim($this->read(['/sbin/sysctl', '-n', 'net.inet.carp.demotion']));
	}

	/** @return list<string> the creator host IDs of the state table: equal on every node when state sync works */
	public function hostIds(): array {
		$ids = [];
		foreach (explode("\n", $this->read(['/sbin/pfctl', '-sc'])) as $line) {
			if (preg_match('/\A\s*(?:0x)?([0-9a-f]{1,8})\s*\z/i', $line, $match) === 1) {
				$ids[] = strtolower($match[1]);
			}
		}
		sort($ids);
		return $ids;
	}

	public function setEnabled(bool $enabled): void {
		$this->require(['/sbin/sysctl', 'net.inet.carp.allow=' . ($enabled ? '1' : '0')]);
	}

	public function resetDemotion(): void {
		$demotion = $this->demotion();
		if ($demotion !== 0) {
			// The sysctl adds what is written to the counter.
			$this->require(['/sbin/sysctl', 'net.inet.carp.demotion=' . (-$demotion)]);
		}
	}

	private function require(array $argv): void {
		if (($this->command)($argv)->exitCode !== 0) {
			throw new RuntimeException('The kernel refused the CARP setting.');
		}
	}
}
