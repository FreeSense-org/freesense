<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/**
 * The pinned "Static ARP" interface option and the per mapping "ARP Table Static Entry": an interface with static ARP answers only
 * the hosts of its static mappings, and listed mappings get permanent ARP entries. It works without the DHCP server. A private
 * record names what this class set, so only that is taken back.
 */
final readonly class StaticArp {
	/** @param ?Closure(list<string>):int $run runs one fixed command and returns its exit status */
	public function __construct(private string $record, private ?Closure $run = null) {}

	/**
	 * @return array{devices:list<string>,entries:array<string,string>} interfaces with static ARP and permanent entries (IP => MAC)
	 */
	public static function plan(DOMDocument $doc): array {
		$devices = $entries = [];
		foreach (ScopeSettings::all($doc) as $role => $settings) {
			try {
				$device = InterfaceBinding::forRole($doc, $role)->device;
			} catch (InvalidArgumentException) {
				continue;
			}
			$all = isset($settings->options['staticArp']);
			if ($all) {
				$devices[] = $device;
			}
			foreach ($settings->reservations as $row) {
				if ($row->mac !== null && $row->address !== null && ($all || isset($row->options['staticArpEntry']))) {
					$entries[$row->address] = $row->mac;
				}
			}
		}
		return ['devices' => $devices, 'entries' => $entries];
	}

	/** @return list<string> what could not be set */
	public function apply(DOMDocument $doc): array {
		$next = self::plan($doc);
		$previous = ['devices' => [], 'entries' => []];
		if (is_file($this->record)) {
			$saved = json_decode((string)file_get_contents($this->record, length: 1048576), true);
			if (is_array($saved) && is_array($saved['devices'] ?? null) && is_array($saved['entries'] ?? null)) {
				$previous = $saved;
			}
		} elseif ($next === $previous) {
			return [];
		}
		$failed = [];
		$run = function (array $command, ?string $failure = null) use (&$failed): void {
			$status = $this->run !== null ? ($this->run)($command) : CommandOutput::read($command, 4096)->exitCode;
			if ($status !== 0 && $failure !== null) {
				$failed[] = $failure;
			}
		};
		foreach ($previous['devices'] as $device) {
			if (is_string($device) && InterfaceBinding::validDevice($device) && !in_array($device, $next['devices'], true)) {
				$run(['/sbin/ifconfig', $device, '-staticarp']);
			}
		}
		foreach (array_keys($previous['entries']) as $address) {
			if (!isset($next['entries'][$address]) && filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
				$run(['/usr/sbin/arp', '-d', $address]);
			}
		}
		// Entries first: an interface that stops answering unknown hosts must already know the listed ones.
		foreach ($next['entries'] as $address => $mac) {
			$run(['/usr/sbin/arp', '-S', $address, $mac], "ARP entry for $address");
		}
		foreach ($next['devices'] as $device) {
			$run(['/sbin/ifconfig', $device, 'staticarp'], "static ARP on $device");
		}
		PrivateFile::replace($this->record, json_encode($next, JSON_THROW_ON_ERROR));
		return $failed;
	}

	/** @throws RuntimeException naming what could not be set */
	public function require(DOMDocument $doc): void {
		$failed = $this->apply($doc);
		if ($failed !== []) {
			throw new RuntimeException('Could not set ' . implode(', ', $failed) . '.');
		}
	}
}
