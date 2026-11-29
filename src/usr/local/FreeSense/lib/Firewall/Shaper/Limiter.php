<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use FreeSense\Firewall\Schedules\Schedule;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * One dummynet limiter (a pipe) with its child queues, or one such queue, in the 1.2 `dnshaper` element names. The number
 * is the dnctl pipe or queue number a rule refers to; the captive portal owns 2000 to 64499.
 */
final readonly class Limiter {
	public const string NAME = '/\A[A-Za-z0-9_-]{1,63}\z/';
	public const int MAX_NUMBER = 1999;
	public const int MAX_BANDWIDTHS = 32;
	public const int MAX_CHILDREN = 64;
	public const array MASKS = ['none', 'srcaddress', 'dstaddress'];
	public const array TEXTS = ['description', 'mask', 'maskbits', 'maskbitsv6', 'delay', 'plr', 'qlimit', 'buckets', 'weight', 'aqm', 'sched'];
	private const string INTEGER = '/\A[0-9]{1,9}\z/';
	private const string DECIMAL = '/\A[0-9]{1,9}(?:\.[0-9]{1,6})?\z/';

	/**
	 * @param array<string,string> $values texts and switches by element name, algorithm parameters included
	 * @param list<array{bw:string,burst:string,bwscale:string,bwsched:string}> $bandwidth of a pipe
	 * @param list<Limiter> $queues the child queues of a pipe
	 */
	public function __construct(public string $name, public int $number, public bool $pipe, public array $values = [],
		public array $bandwidth = [], public array $queues = []) {}

	public function text(string $field): string {
		return $this->values[$field] ?? '';
	}

	public function enabled(): bool {
		return $this->text('enabled') !== '';
	}

	public function aqm(): string {
		return $this->text('aqm') === '' ? 'droptail' : $this->text('aqm');
	}

	public function scheduler(): string {
		return $this->text('sched') === '' ? 'wf2q+' : $this->text('sched');
	}

	/** @param list<Limiter> $queues */
	public function withQueues(array $queues): self {
		return new self($this->name, $this->number, $this->pipe, $this->values, $this->bandwidth, array_values($queues));
	}

	public function withNumber(int $number): self {
		return new self($this->name, $number, $this->pipe, $this->values, $this->bandwidth, $this->queues);
	}

	/** @return list<string> the schedules the bandwidth entries name */
	public function schedules(): array {
		return array_values(array_unique(array_filter(array_column($this->bandwidth, 'bwsched'), static fn(string $name): bool => $name !== 'none')));
	}

	/** The checks of the 1.2 limiter page; uniqueness and schedules are checked against the whole list. */
	public function validate(): void {
		if (preg_match(self::NAME, $this->name) !== 1) {
			throw new InvalidField('newname', 'Names must be up to 63 letters, digits, _ or - only.');
		}
		if ($this->number < 1 || $this->number > self::MAX_NUMBER) {
			throw new InvalidField('newname', 'The limiter number is out of range.');
		}
		$integer = function (string $field, int $min, int $max, string $message): void {
			$value = $this->text($field);
			if ($value !== '' && (preg_match(self::INTEGER, $value) !== 1 || (int)$value < $min || (int)$value > $max)) {
				throw new InvalidField($field, $message);
			}
		};
		$plr = $this->text('plr');
		if ($plr !== '' && (preg_match(self::DECIMAL, $plr) !== 1 || (float)$plr > 1)) {
			throw new InvalidField('plr', 'Packet Loss Rate must be a value between 0 and 1.');
		}
		$integer('buckets', 16, 65535, 'Buckets must be an integer between 16 and 65535.');
		$integer('qlimit', 1, 1000000, 'Queue length must be a positive integer.');
		$integer('delay', 0, 10000, 'Delay must be an integer between 0 and 10000.');
		$integer('weight', 1, 100, 'Weight must be an integer between 1 and 100.');
		if (!in_array($this->text('mask') === '' ? 'none' : $this->text('mask'), self::MASKS, true)) {
			throw new InvalidField('mask', 'Select a mask.');
		}
		$integer('maskbits', 1, 32, 'IPv4 bit mask must be blank or numeric value between 1 and 32.');
		$integer('maskbitsv6', 1, 128, 'IPv6 bit mask must be blank or numeric value between 1 and 128.');
		if (strlen($this->text('description')) > 255 || ($this->text('description') !== ''
			&& !TextFormat::PrintableLine->accepts($this->text('description')))) {
			throw new InvalidField('description', 'Enter one printable line of up to 255 bytes.');
		}
		if (!isset(DummynetCatalog::queueManagement()[$this->aqm()])) {
			throw new InvalidField('aqm', 'Selected AQM not recognized.');
		}
		if ($this->pipe && !isset(DummynetCatalog::schedulers()[$this->scheduler()])) {
			throw new InvalidField('sched', 'Selected scheduler not recognized.');
		}
		foreach (DummynetCatalog::elements() as $element) {
			if ($this->text($element) !== '' && preg_match(self::DECIMAL, $this->text($element)) !== 1) {
				throw new InvalidField($element, 'Algorithm parameters must be numbers.');
			}
		}
		if (!$this->pipe) {
			if ($this->bandwidth !== [] || $this->queues !== []) {
				throw new InvalidField('newname', 'A limiter queue has neither bandwidth nor queues of its own.');
			}
			return;
		}
		$this->validateBandwidth();
		if (count($this->queues) > self::MAX_CHILDREN) {
			throw new InvalidField('newname', 'A limiter holds at most ' . self::MAX_CHILDREN . ' queues.');
		}
		foreach ($this->queues as $queue) {
			$queue->validate();
		}
	}

	private function validateBandwidth(): void {
		if ($this->bandwidth === []) {
			throw new InvalidField('bandwidth', 'At least one bandwidth specification is necessary.');
		}
		if (count($this->bandwidth) > self::MAX_BANDWIDTHS) {
			throw new InvalidField('bandwidth', 'A limiter holds at most ' . self::MAX_BANDWIDTHS . ' bandwidth entries.');
		}
		foreach ($this->bandwidth as $entry) {
			if (preg_match(self::INTEGER, $entry['bw']) !== 1 || (int)$entry['bw'] < 1) {
				throw new InvalidField('bandwidth', 'Bandwidth must be a positive integer.');
			}
			if (!in_array($entry['bwscale'], ShaperUnits::absolute(), true)) {
				throw new InvalidField('bandwidth', 'Select a bandwidth unit.');
			}
			if ($entry['burst'] !== '' && preg_match(self::INTEGER, $entry['burst']) !== 1) {
				throw new InvalidField('bandwidth', 'Burst must be an integer.');
			}
			if ($entry['bwsched'] !== 'none' && !Schedule::validName($entry['bwsched'])) {
				throw new InvalidField('bandwidth', 'Select a schedule or none.');
			}
		}
		if (count($this->bandwidth) > 1 && in_array('none', array_column($this->bandwidth, 'bwsched'), true)) {
			throw new InvalidField('bandwidth', 'If more than one bandwidth is configured, every entry needs a schedule.');
		}
	}

	/** @return array<string,mixed> */
	public function record(): array {
		return ['name' => $this->name, 'number' => $this->number] + $this->values
			+ ($this->pipe ? ['bandwidth' => $this->bandwidth, 'queues' => array_map(static fn(self $queue): array => $queue->record(), $this->queues)] : []);
	}
}
