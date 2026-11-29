<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

/**
 * One kernel device: what it needs, how it is built and what is set after it exists.
 *
 * The digest says when a device has to be destroyed and built again, so it describes the wanted device. What only follows the
 * observed system (which members exist now, up or down) is applied to the existing device instead.
 */
final readonly class DeviceUnit {
	/**
	 * @param list<string> $needs devices that must exist first
	 * @param ?list<list<string>> $commands argument vectors that must succeed; null while the unit waits for something
	 * @param list<list<string>> $extra argument vectors that may fail (a route that exists, a missing optional member)
	 * @param ?array $identity the wanted state when the commands also depend on what is observed; null: the commands
	 * @param array<string,array{commands:list<list<string>>,extra:list<list<string>>}> $members how each present member joins
	 * @param ?bool $up bring an existing device up or down without rebuilding it; null: leave it
	 */
	public function __construct(public string $name, public array $needs, public ?array $commands, public array $extra = [],
		public string $pending = '', public ?array $identity = null, public array $members = [], public ?bool $up = null) {}

	public function digest(): string {
		return hash('sha256', json_encode($this->identity ?? [$this->commands, $this->extra], JSON_THROW_ON_ERROR));
	}

	/** @return list<string> */
	public static function ifconfig(string ...$arguments): array {
		return ['/sbin/ifconfig', ...array_values($arguments)];
	}
}
