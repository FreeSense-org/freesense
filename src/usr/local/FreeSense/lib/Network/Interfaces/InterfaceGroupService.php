<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use Closure;
use DOMDocument;
use FreeSense\Config\JsonInput;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\KernelBoot;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use stdClass;

/** Reconcile kernel memberships under the configuration lock, then this service's private ownership lock. */
final readonly class InterfaceGroupService {
	private const int MAX_RECEIPT = 4194304;
	private string $file;

	public function __construct(private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-ifgroups'),
		private Closure $command = CommandOutput::read(...), private SystemFacts $facts = new SystemInfo()) {
		$this->file = $state->directory . '/ownership.json';
	}

	private function query(array $args, int $limit): string {
		$result = ($this->command)($args, $limit);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('Could not query or update native interface group membership.');
		}
		return $result->stdout;
	}

	private function epoch(): string {
		return KernelBoot::current($this->facts);
	}

	/** Dedicated membership queries contain device names only, independently of interface descriptions or address text. */
	private function snapshot(array $names): array {
		try {
			$rows = $this->facts->interfaces();
		} catch (RuntimeException) {
			throw new RuntimeException('Could not query or update native interface group membership.');
		}
		if ($rows === []) {
			throw new RuntimeException('Kernel membership listing contains no interfaces.');
		}
		$interfaces = array_fill_keys(array_column($rows, 'name'), true);
		$groups = [];
		foreach ($names as $name) {
			$members = array_column(array_filter($rows, static fn(array $row): bool => in_array($name, $row['groups'] ?? [], true)), 'name');
			if (array_diff($members, array_keys($interfaces)) || count($members) !== count(array_unique($members))) {
				throw new RuntimeException('Kernel interfaces changed while reading group membership. Retry reconciliation.');
			}
			$groups[$name] = $members;
		}
		return ['interfaces' => $interfaces, 'groups' => $groups];
	}

	private function record(): ?stdClass {
		clearstatcache(true, $this->file);
		$stat = @lstat($this->file);
		if ($stat === false) {
			return null;
		}
		if (($stat['mode'] & 0177777) !== 0100600 || $stat['uid'] !== 0 || $stat['size'] > self::MAX_RECEIPT) {
			throw new RuntimeException('The native group ownership receipt is not a private regular file.');
		}
		$bytes = file_get_contents($this->file, length: self::MAX_RECEIPT + 1);
		$raw = $bytes === false ? null : JsonInput::decode($bytes, self::MAX_RECEIPT);
		if (!$raw instanceof stdClass || count(get_object_vars($raw)) !== 3 || !is_string($raw->boot ?? null)
			|| !preg_match('/\A[0-9]{1,12}\.[0-9]{1,6}\z/', $raw->boot)
			|| !($raw->before ?? null) instanceof stdClass || !($raw->target ?? null) instanceof stdClass) {
			throw new RuntimeException('Invalid native interface group ownership receipt.');
		}
		return $raw;
	}

	private function remember(string $boot, NativeGroupMembership $before, NativeGroupMembership $target): void {
		$bytes = json_encode(['boot' => $boot, 'before' => (object)$before->groups, 'target' => (object)$target->groups], JSON_THROW_ON_ERROR);
		if (strlen($bytes) > self::MAX_RECEIPT) {
			throw new RuntimeException('Native interface group ownership exceeds the receipt budget.');
		}
		PrivateFile::replace($this->file, $bytes);
	}

	public function reconcile(DOMDocument $doc, bool $apply = true): array {
		$want = NativeGroupMembership::desired($doc);
		return $this->state->exclusive(function () use ($want, $apply): array {
			$record = $this->record();
			if ($record === null && !$want->groups) {
				return ['state'=>'current', 'changes'=>0];
			}
			$boot = $this->epoch();
			$sameBoot = ($record->boot ?? null) === $boot;
			$before = new NativeGroupMembership($sameBoot ? get_object_vars($record->before) : []);
			$pending = new NativeGroupMembership($sameBoot ? get_object_vars($record->target) : []);
			$names = array_keys($want->groups + $before->groups + $pending->groups);
			$plan = $want->changes($this->snapshot($names), $before, $pending);
			$commands = $plan['commands'];
			$current = !$commands && $sameBoot && $before->groups === $want->groups && $pending->groups === $want->groups;
			if (!$apply || $current) {
				return ['state'=>$current ? 'current' : 'pending', 'changes'=>count($commands)];
			}
			if ($commands) {
				// Commit the allowed transition before any ioctl, including the first step of a rename.
				$observed = new NativeGroupMembership($plan['before']);
				$this->remember($boot, $observed, $want);
				foreach ($commands as $command) {
					$this->query(['/sbin/ifconfig', ...$command], 4096);
				}
				if ($want->changes($this->snapshot($names), $observed, $want)['commands']) {
					throw new RuntimeException('The kernel membership did not reach the saved configuration. Retry reconciliation.');
				}
			}
			$this->remember($boot, $want, $want);
			return ['state'=>'current', 'changes'=>count($commands)];
		});
	}
}
