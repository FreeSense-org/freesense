<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use DateTimeImmutable;
use DOMDocument;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;

/**
 * When the system looks for a release, what it does with one and which channel it follows: the `system/update/policy` element of
 * the configuration (planning/update-formats.md, "Device interface"). Every value has a default, so a configuration without the
 * element, such as an imported 1.2 file, reads as: weekly on Sunday at 03:00, only tell, no automatic security updates, channel
 * test, window 02:00 to 05:00. The channel default is temporary: no signed v2 `devel` channel is promoted yet, so a first boot
 * follows `test`; it goes back to `devel` after the first promote (planning/update-formats.md). A stored value that is not valid reads as its default; saving the page writes valid values only.
 * The window is a time of day on this device's clock. A window whose end is before its start runs over midnight.
 */
final readonly class UpdatePolicy {
	public const string ERROR_DAY_WEEKLY = 'Choose a day of the week.';
	public const string ERROR_DAY_MONTHLY = 'Choose a day of the month from 1 to 28.';
	public const string ERROR_DAY = 'Choose a day.';
	public const string ERROR_TIME = 'Enter a time as HH:MM, for example 03:00.';
	public const string ERROR_WINDOW = 'The maintenance window must not be empty. Choose different start and end times.';
	public const string ERROR_CHANNEL_TEST = 'The test channel is only available on Development builds.';
	public const string ERROR_CHANNEL_UNKNOWN = 'Choose one of the update channels.';
	public const string ERROR_INTERVAL = 'Choose how often to check for updates.';
	public const string ERROR_BEHAVIOUR = 'Choose what to do when an update is found.';
	public const int DAY_MAX = 28;

	/** The config children, in the order they are written. */
	public const array FIELDS = ['check_interval', 'check_day', 'check_time', 'behaviour', 'security_auto', 'channel', 'window_start', 'window_end'];

	public function __construct(public UpdateInterval $interval = UpdateInterval::Weekly, public int $checkDay = 0, public string $checkTime = '03:00',
		public UpdateBehaviour $behaviour = UpdateBehaviour::Notify, public bool $securityAuto = false,
		public UpdateChannel $channel = UpdateChannel::Test, public string $windowStart = '02:00', public string $windowEnd = '05:00') {}

	public static function defaults(): self {
		return new self();
	}

	/** The policy of a configuration; absent or invalid values read as their defaults. */
	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'system', 'update', 'policy');
		$defaults = self::defaults();
		$day = $section->text('check_day');
		$time = static fn(string $name, string $default): string => self::validTime(trim((string)$section->text($name))) ? trim((string)$section->text($name)) : $default;
		$policy = new self(UpdateInterval::tryFrom(trim((string)$section->text('check_interval'))) ?? $defaults->interval,
			$day !== null && preg_match('/\A[0-9]{1,2}\z/', trim($day)) === 1 ? (int)trim($day) : $defaults->checkDay,
			$time('check_time', $defaults->checkTime),
			UpdateBehaviour::tryFrom(trim((string)$section->text('behaviour'))) ?? $defaults->behaviour,
			$section->text('security_auto') === null ? $defaults->securityAuto : $section->flag('security_auto'),
			UpdateChannel::tryFrom(trim((string)$section->text('channel'))) ?? $defaults->channel,
			$time('window_start', $defaults->windowStart), $time('window_end', $defaults->windowEnd));
		// A day outside the range of the interval, or an empty window, cannot have been saved by this system; use the defaults.
		$day = $policy->dayError() === null ? $policy->checkDay : ($policy->interval === UpdateInterval::Monthly ? 1 : $defaults->checkDay);
		$empty = $policy->windowStart === $policy->windowEnd;
		return new self($policy->interval, $day, $policy->checkTime, $policy->behaviour, $policy->securityAuto, $policy->channel,
			$empty ? $defaults->windowStart : $policy->windowStart, $empty ? $defaults->windowEnd : $policy->windowEnd);
	}

	/**
	 * Validate every value of a save request; the first failing field is reported at its input.
	 * @param array<string,mixed> $fields the policy fields as the form sends them (`security_auto` is a boolean, `check_day` an integer)
	 * @throws InvalidField
	 */
	public static function fromFields(array $fields, UpdateChannelCatalog $catalog): self {
		$interval = UpdateInterval::tryFrom((string)($fields['check_interval'] ?? '')) ?? throw new InvalidField('check_interval', self::ERROR_INTERVAL);
		$behaviour = UpdateBehaviour::tryFrom((string)($fields['behaviour'] ?? '')) ?? throw new InvalidField('behaviour', self::ERROR_BEHAVIOUR);
		$channel = UpdateChannel::tryFrom((string)($fields['channel'] ?? '')) ?? throw new InvalidField('channel', self::ERROR_CHANNEL_UNKNOWN);
		if (!$catalog->offers($channel)) {
			throw new InvalidField('channel', $channel === UpdateChannel::Test ? self::ERROR_CHANNEL_TEST : UpdateSettings::ERROR_CHANNEL);
		}
		$day = $fields['check_day'] ?? null;
		if (!is_int($day) || $day < 0 || $day > self::DAY_MAX) {
			throw new InvalidField('check_day', self::ERROR_DAY);
		}
		foreach (['check_time', 'window_start', 'window_end'] as $name) {
			if (!is_string($fields[$name] ?? null) || !self::validTime($fields[$name])) {
				throw new InvalidField($name, self::ERROR_TIME);
			}
		}
		if (!is_bool($fields['security_auto'] ?? null)) {
			throw new InvalidField('security_auto', 'Choose whether security updates install automatically.');
		}
		$policy = new self($interval, $day, $fields['check_time'], $behaviour, $fields['security_auto'], $channel, $fields['window_start'], $fields['window_end']);
		if (($error = $policy->dayError()) !== null) {
			throw new InvalidField('check_day', $error);
		}
		if ($policy->windowStart === $policy->windowEnd) {
			throw new InvalidField('window_end', self::ERROR_WINDOW);
		}
		return $policy;
	}

	public static function validTime(?string $text): bool {
		return $text !== null && preg_match('/\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z/D', $text) === 1;
	}

	private function dayError(): ?string {
		return match ($this->interval) {
			UpdateInterval::Weekly => $this->checkDay > 6 ? self::ERROR_DAY_WEEKLY : null,
			UpdateInterval::Monthly => $this->checkDay < 1 || $this->checkDay > self::DAY_MAX ? self::ERROR_DAY_MONTHLY : null,
			default => $this->checkDay > self::DAY_MAX ? self::ERROR_DAY : null,
		};
	}

	/** Write the eight values under `system/update/policy`; no other element of the document is touched. */
	public function write(DOMDocument $document): void {
		$section = ConfigSection::create($document, 'system', 'update', 'policy');
		foreach ($this->stored() as $name => $value) {
			$section->set($name, $value);
		}
	}

	/** @return array<string,string> the config children */
	public function stored(): array {
		return ['check_interval' => $this->interval->value, 'check_day' => (string)$this->checkDay, 'check_time' => $this->checkTime,
			'behaviour' => $this->behaviour->value, 'security_auto' => $this->securityAuto ? 'yes' : 'no', 'channel' => $this->channel->value,
			'window_start' => $this->windowStart, 'window_end' => $this->windowEnd];
	}

	/** @return array{check_interval:string,check_day:int,check_time:string,behaviour:string,security_auto:bool,channel:string,window_start:string,window_end:string} */
	public function view(): array {
		return ['check_interval' => $this->interval->value, 'check_day' => $this->checkDay, 'check_time' => $this->checkTime,
			'behaviour' => $this->behaviour->value, 'security_auto' => $this->securityAuto, 'channel' => $this->channel->value,
			'window_start' => $this->windowStart, 'window_end' => $this->windowEnd];
	}

	public function checkDisabled(): bool {
		return $this->interval === UpdateInterval::Off;
	}

	public function withChannel(UpdateChannel $channel): self {
		return new self($this->interval, $this->checkDay, $this->checkTime, $this->behaviour, $this->securityAuto, $channel, $this->windowStart, $this->windowEnd);
	}

	public function withInterval(UpdateInterval $interval): self {
		return new self($interval, $this->checkDay, $this->checkTime, $this->behaviour, $this->securityAuto, $this->channel, $this->windowStart, $this->windowEnd);
	}

	/** Whether a release found by a check is installed without anyone asking. */
	public function installsAutomatically(bool $security): bool {
		return $this->behaviour === UpdateBehaviour::Install || ($this->securityAuto && $security);
	}

	/** Whether `$now` (device time) lies inside the maintenance window. The end is exclusive. */
	public function inWindow(DateTimeImmutable $now): bool {
		$minute = (int)$now->format('G') * 60 + (int)$now->format('i');
		$start = self::minutes($this->windowStart);
		$end = self::minutes($this->windowEnd);
		return $start < $end ? $minute >= $start && $minute < $end : $minute >= $start || $minute < $end;
	}

	/** The latest scheduled check at or before `$now`, or null when checks are off. */
	public function lastCheckSlot(DateTimeImmutable $now): ?DateTimeImmutable {
		[$hour, $minute] = array_map('intval', explode(':', $this->checkTime));
		$today = $now->setTime($hour, $minute);
		switch ($this->interval) {
			case UpdateInterval::Off:
				return null;
			case UpdateInterval::Daily:
				return $today <= $now ? $today : $today->modify('-1 day');
			case UpdateInterval::Weekly:
				$slot = $today->modify('-' . (((int)$now->format('w') - $this->checkDay + 7) % 7) . ' days');
				return $slot <= $now ? $slot : $slot->modify('-7 days');
			case UpdateInterval::Monthly:
				$slot = $this->monthSlot($now, 0);
				return $slot <= $now ? $slot : $this->monthSlot($now, -1);
		}
	}

	/** The first scheduled check after `$now`, or null when checks are off. */
	public function nextCheckSlot(DateTimeImmutable $now): ?DateTimeImmutable {
		$last = $this->lastCheckSlot($now);
		if ($last === null) {
			return null;
		}
		return match ($this->interval) {
			UpdateInterval::Daily => $last->modify('+1 day'),
			UpdateInterval::Weekly => $last->modify('+7 days'),
			default => $this->monthSlot($last, 1),
		};
	}

	/** The check time on the check day of the month `$offset` months from the one of `$reference`. */
	private function monthSlot(DateTimeImmutable $reference, int $offset): DateTimeImmutable {
		[$hour, $minute] = array_map('intval', explode(':', $this->checkTime));
		$first = $reference->modify('first day of this month')->modify(sprintf('%+d month', $offset));
		return $first->setDate((int)$first->format('Y'), (int)$first->format('n'), max(1, $this->checkDay))->setTime($hour, $minute);
	}

	private static function minutes(string $time): int {
		return (int)substr($time, 0, 2) * 60 + (int)substr($time, 3, 2);
	}
}
