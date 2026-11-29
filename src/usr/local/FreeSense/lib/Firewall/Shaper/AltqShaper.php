<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** The queue tree of one interface and the checks 1.2 applies to it. Every change is checked on the whole tree. */
final readonly class AltqShaper {
	public const array SCHEDULERS = ['HFSC', 'CBQ', 'FAIRQ', 'CODELQ', 'PRIQ'];
	public const int MAX_QUEUES = 128;
	public const string NAME = '/\A[A-Za-z0-9_-]{1,63}\z/';
	private const string CURVE_BANDWIDTH = '/\A[0-9]{1,9}(?:\.[0-9]{1,6})?(?:[MKG]?b|%)\z/';
	private const string NUMBER = '/\A[0-9]{1,9}(?:\.[0-9]{1,6})?\z/';
	private const string INTEGER = '/\A[0-9]{1,9}\z/';

	public function __construct(public string $interface, public AltqQueue $root) {}

	public function scheduler(): string {
		return $this->root->text('scheduler');
	}

	/** Whether queues of this scheduler can hold queues of their own. */
	public static function nests(string $scheduler): bool {
		return in_array($scheduler, ['HFSC', 'CBQ'], true);
	}

	public static function priorityLimit(string $scheduler): ?int {
		return match ($scheduler) { 'PRIQ' => 15, 'CBQ', 'FAIRQ' => 7, default => null };
	}

	/** The name of the enabled default queue, or null (1.2 then loads no queues for the interface). */
	public function defaultQueue(): ?string {
		$find = static function (AltqQueue $queue) use (&$find): ?string {
			foreach ($queue->children as $child) {
				if (!$child->enabled()) continue;
				if ($child->has('default')) return $child->name;
				if (($name = $find($child)) !== null) return $name;
			}
			return null;
		};
		return $find($this->root);
	}

	/**
	 * The 1.2 page checks for the whole tree.
	 * @throws InvalidField naming the field of the offending queue
	 */
	public function validate(): void {
		$root = $this->root;
		$scheduler = $this->scheduler();
		if (!InterfaceBinding::validRole($this->interface)) {
			throw new InvalidField('interface', 'Select an assigned interface.');
		}
		if (!in_array($scheduler, self::SCHEDULERS, true)) {
			throw new InvalidField('scheduler', 'Select a scheduler type.');
		}
		$bandwidth = $root->text('bandwidth');
		$unit = ShaperUnits::tryFrom($root->text('bandwidthtype'));
		if ($bandwidth === '') {
			throw new InvalidField('bandwidth', 'Bandwidth must be set. This is usually the interface speed.');
		}
		if (preg_match(self::NUMBER, $bandwidth) !== 1 || (float)$bandwidth <= 0) {
			throw new InvalidField('bandwidth', 'Bandwidth must be a positive number.');
		}
		if ($unit === null) {
			throw new InvalidField('bandwidthtype', 'Select a bandwidth unit.');
		}
		if ($unit === ShaperUnits::Percent && (float)$bandwidth > 100) {
			throw new InvalidField('bandwidth', 'Bandwidth in percentage should be between 1 and 100.');
		}
		foreach (['qlimit' => 'Queue limit', 'tbrconfig' => 'TBR size'] as $field => $label) {
			$value = $root->text($field);
			if ($value !== '' && (preg_match(self::INTEGER, $value) !== 1 || (int)$value < 1)) {
				throw new InvalidField($field, "$label must be a positive integer.");
			}
		}
		if ($scheduler === 'CODELQ') {
			if ($root->text('qlimit') !== '') {
				throw new InvalidField('qlimit', 'CODELQ scheduler does not support the queue limit parameter.');
			}
			if ($root->children !== []) {
				throw new InvalidField('scheduler', 'CODELQ has no child queues. Delete the queues first.');
			}
		}
		$names = $root->names();
		if (count($names) > self::MAX_QUEUES) {
			throw new InvalidField('newname', 'An interface holds at most ' . self::MAX_QUEUES . ' queues.');
		}
		if (count($names) !== count(array_unique($names))) {
			throw new InvalidField('newname', 'A queue with the same name already exists.');
		}
		$defaults = 0;
		$this->children($root, $unit === ShaperUnits::Percent ? 0.0 : $unit->bits((float)$bandwidth, 0), $defaults);
		if ($defaults > 1) {
			throw new InvalidField('default', 'Only one default queue per interface is allowed.');
		}
	}

	private function children(AltqQueue $parent, float $parentBits, int &$defaults): void {
		$scheduler = $this->scheduler();
		$sum = 0.0;
		$priorities = [];
		foreach ($parent->children as $queue) {
			if (preg_match(self::NAME, $queue->name) !== 1 || str_starts_with($queue->name, 'root_')) {
				throw new InvalidField('newname', 'Queue names must be alphanumeric and _ or - only, and must not start with root_.');
			}
			$limit = self::priorityLimit($scheduler);
			$priority = $queue->text('priority');
			if ($limit !== null && ($priority !== '' || $scheduler === 'PRIQ')) {
				if (preg_match(self::INTEGER, $priority) !== 1 || (int)$priority > $limit) {
					throw new InvalidField('priority', "The priority of queue {$queue->name} must be an integer between 0 and $limit.");
				}
				if (in_array($scheduler, ['FAIRQ', 'PRIQ'], true) && isset($priorities[(int)$priority])) {
					throw new InvalidField('priority', "The priority $priority is already used by queue {$priorities[(int)$priority]}.");
				}
				$priorities[(int)$priority] = $queue->name;
			}
			$qlimit = $queue->text('qlimit');
			if ($qlimit !== '' && (preg_match(self::INTEGER, $qlimit) !== 1 || (int)$qlimit < 1)) {
				throw new InvalidField('qlimit', 'Queue limit must be a positive integer.');
			}
			$bandwidth = $queue->text('bandwidth');
			$bits = $parentBits;
			if ($bandwidth !== '' && $scheduler !== 'PRIQ') {
				if (preg_match(self::NUMBER, $bandwidth) !== 1) {
					throw new InvalidField('bandwidth', 'Bandwidth must be a number.');
				}
				$unit = ShaperUnits::tryFrom($queue->text('bandwidthtype'))
					?? throw new InvalidField('bandwidthtype', 'Select a bandwidth unit.');
				if ($unit === ShaperUnits::Percent) {
					if ((float)$bandwidth > 100) {
						throw new InvalidField('bandwidth', 'Bandwidth in percentage should be between 1 and 100.');
					}
				} else {
					$sum += $unit->bits((float)$bandwidth, 0);
				}
				$bits = $unit->bits((float)$bandwidth, $parentBits);
			}
			if ($queue->text('buckets') !== '' && preg_match(self::INTEGER, $queue->text('buckets')) !== 1) {
				throw new InvalidField('buckets', 'The number of buckets must be an integer.');
			}
			if ($queue->text('hogs') !== '' && preg_match(self::CURVE_BANDWIDTH, $queue->text('hogs')) !== 1) {
				throw new InvalidField('hogs', 'The hogs bandwidth needs a value with Kb, Mb, Gb, b or %.');
			}
			if (strlen($queue->text('description')) > 255 || ($queue->has('description')
				&& !TextFormat::PrintableLine->accepts($queue->text('description')))) {
				throw new InvalidField('description', 'Enter one printable line of up to 255 bytes.');
			}
			$this->curves($queue);
			if ($queue->children !== []) {
				if (!self::nests($scheduler)) {
					throw new InvalidField('newname', "$scheduler queues cannot have child queues.");
				}
				if ($queue->has('default')) {
					throw new InvalidField('default', "The default queue {$queue->name} cannot have child queues.");
				}
			}
			if ($queue->has('default') && $queue->enabled()) {
				$defaults++;
			}
			$this->children($queue, $bits, $defaults);
		}
		// Children given in percent share the parent; only absolute values can be compared (1.2).
		if ($parentBits > 0 && $sum > $parentBits) {
			throw new InvalidField('bandwidth', 'The sum of child bandwidth is higher than parent.');
		}
	}

	private function curves(AltqQueue $queue): void {
		if ($queue->curves !== [] && $this->scheduler() !== 'HFSC') {
			throw new InvalidField('linkshare', 'Service curves belong to HFSC queues.');
		}
		foreach ($queue->curves as $curve => $members) {
			['m1' => $m1, 'd' => $d, 'm2' => $m2] = $members;
			if ($m1 !== '' && $d === '') {
				throw new InvalidField($curve . '2', "$curve service curve defined but missing (d) value");
			}
			if ($d !== '' && $m1 === '') {
				throw new InvalidField($curve . '1', "$curve service curve defined but missing initial bandwidth (m1) value");
			}
			if ($m1 !== '' && preg_match(self::CURVE_BANDWIDTH, $m1) !== 1) {
				throw new InvalidField($curve . '1', "$curve m1 value needs to be Kb, Mb, Gb, or %");
			}
			if ($d !== '' && preg_match(self::NUMBER, $d) !== 1) {
				throw new InvalidField($curve . '2', "$curve d value needs to be numeric");
			}
			if ($m2 !== '' && preg_match(self::CURVE_BANDWIDTH, $m2) !== 1) {
				throw new InvalidField($curve . '3', "$curve m2 value needs to be Kb, Mb, Gb, or %");
			}
			if ($m2 === '') {
				throw new InvalidField($curve . '3', "The $curve service curve needs the m2 value.");
			}
		}
	}
}
