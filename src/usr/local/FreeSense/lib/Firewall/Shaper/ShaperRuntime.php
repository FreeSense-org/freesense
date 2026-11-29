<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use Closure;
use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\PfFacts;
use RuntimeException;

/**
 * Load the shaper of a generation around its PF rules, under the activation lock: the dummynet pipes and ALTQ queues
 * first, so that every rule finds what it names, and afterwards drop the limiters the generation no longer has. Only
 * pipe and queue numbers this owner configured are deleted; the captive portal's pipes (2000 and up) are never touched.
 */
final readonly class ShaperRuntime {
	public const string RECORD = '/var/run/freesense-limiters.json';

	/** @param ?Closure(list<string>):array{int,string} $run */
	public function __construct(private PfFacts $facts, private ?Closure $run = null, private string $record = self::RECORD) {}

	/**
	 * @param string $rules the file holding the candidate text
	 * @param list<string> $open the open schedules of the generation
	 */
	public function prepare(?ShaperPolicy $policy, array $open, string $rules): void {
		if ($policy !== null && $policy->limiters !== []) {
			$this->command(['/sbin/kldload', '-n', 'dummynet'], 'dummynet is not available');
			foreach (['net.inet.ip.dummynet.io_fast' => 1, 'net.inet.ip.dummynet.hash_size' => 256,
				'net.inet.ip.dummynet.pipe_slot_limit' => $policy->slotLimit()] as $name => $value) {
				$this->command(['/sbin/sysctl', "$name=$value"], "the setting $name could not be changed", tolerate: true);
			}
			// Record before configuring: an interrupted run must still be able to remove what it created.
			$this->write($this->owned() + $this->numbers($policy));
			foreach ($policy->commands($open) as $words) {
				$this->command(['/sbin/dnctl', '-q', ...$words], "limiter $words[0] $words[1] was refused");
			}
		}
		// PF keeps queues unless the queue set itself is loaded: also to remove the last one.
		if (($policy !== null && $policy->altq !== []) || $this->facts->pfQueues() !== []) {
			$this->command(['/sbin/pfctl', '-q', '-A', '-o', 'none', '-f', $rules], 'the traffic shaper queues were refused');
			$this->verify($policy);
		}
	}

	/** After the rules are loaded nothing refers to the limiters that are gone. */
	public function retire(?ShaperPolicy $policy): void {
		$owned = $this->owned();
		$wanted = $policy === null ? [] : $this->numbers($policy);
		// Queues before the pipes they belong to.
		$gone = array_keys(array_diff_key($owned, $wanted));
		usort($gone, static fn(string $a, string $b): int => str_starts_with($b, 'queue') <=> str_starts_with($a, 'queue'));
		foreach ($gone as $key) {
			[$kind, $number] = explode(' ', $key);
			$this->command(['/sbin/dnctl', '-q', $kind, 'delete', $number], "limiter $key was not removed", tolerate: true);
		}
		if ($owned !== [] || $wanted !== []) $this->write($wanted);
	}

	/** The queues PF reports must be those of the generation. */
	private function verify(?ShaperPolicy $policy): void {
		$running = [];
		foreach ($this->facts->pfQueues() as $queue) {
			if (!str_starts_with($queue['name'], 'root_')) $running[$queue['interface'] . ' ' . $queue['name']] = true;
		}
		$wanted = [];
		foreach ($policy?->queues ?? [] as [$device, $name]) {
			$wanted["$device $name"] = true;
		}
		if (array_diff_key($wanted, $running) !== [] || array_diff_key($running, $wanted) !== []) {
			throw new RuntimeException('The traffic shaper queues have unconfirmed native readback.');
		}
	}

	/** @return array<string,true> */
	private function numbers(ShaperPolicy $policy): array {
		$numbers = [];
		foreach ($policy->limiters as $limiter) {
			$numbers["{$limiter['kind']} {$limiter['number']}"] = true;
		}
		return $numbers;
	}

	/** @return array<string,true> */
	private function owned(): array {
		clearstatcache(true, $this->record);
		$list = is_file($this->record) ? json_decode((string)file_get_contents($this->record), true) : [];
		$owned = [];
		foreach (is_array($list) ? $list : [] as $key) {
			if (is_string($key) && preg_match('/\A(?:pipe|queue) [1-9][0-9]{0,3}\z/D', $key) === 1) $owned[$key] = true;
		}
		return $owned;
	}

	/** @param array<string,true> $numbers */
	private function write(array $numbers): void {
		PrivateFile::replace($this->record, json_encode(array_keys($numbers), JSON_THROW_ON_ERROR));
	}

	/** @param list<string> $argv */
	private function command(array $argv, string $message, bool $tolerate = false): void {
		if ($this->run === null) {
			$result = CommandOutput::read($argv, 65536, ['LC_ALL' => 'C', 'PATH' => '/sbin:/bin:/usr/sbin:/usr/bin']);
			$code = $result->exitCode;
		} else {
			[$code] = ($this->run)($argv);
		}
		if ($code !== 0 && !$tolerate) {
			throw new DomainException("The traffic shaper was not loaded: $message.");
		}
	}
}
