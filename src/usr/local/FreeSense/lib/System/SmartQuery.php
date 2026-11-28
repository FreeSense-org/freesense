<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use FreeSense\Http\ScalarInput;
use FreeSense\Validation\InvalidField;

/** Syntax-checked query for Diagnostics > S.M.A.R.T. Status. The drive itself is checked against the live list when read. */
final readonly class SmartQuery {
	public const array INFO = [
		'x' => 'All SMART and Non-SMART Information', 'a' => 'All SMART Information', 'i' => 'Device Information',
		'H' => 'Device Health', 'c' => 'SMART Capabilities', 'A' => 'SMART Attributes',
	];
	public const array LOGS = [
		'error' => 'Summary Error Log', 'xerror' => 'Extended Error Log', 'selftest' => 'SMART Self-Test Log',
		'xselftest' => 'Extended Self-Test Log', 'selective' => 'Selective Self-Test Log', 'directory' => 'Log Directory',
		'scttemp' => 'Device Temperature Log (ATA Only)', 'devstat' => 'Device Statistics (ATA Only)',
		'sataphy' => 'SATA PHY Events (SATA Only)', 'sasphy' => 'SAS PHY Events (SAS Only)', 'nvmelog' => 'NVMe Log (NVMe Only)',
		'ssd' => 'SSD Device Statistics (ATA/SCSI)',
	];
	public const array TESTS = ['offline' => 'Offline Test', 'short' => 'Short Test', 'long' => 'Long Test', 'conveyance' => 'Conveyance Test'];

	private function __construct(public ?string $device, public string $view, public string $type) {}

	public static function schema(): array {
		return [
			'device' => ['type' => 'string', 'format' => 'diskDevice', 'maxBytes' => 15, 'required' => false],
			'view' => ['type' => 'enum', 'choices' => ['info', 'logs'], 'default' => 'info', 'required' => false],
			'type' => ['type' => 'enum', 'choices' => [...array_map('strval', array_keys(self::INFO)), ...array_keys(self::LOGS)], 'required' => false],
		];
	}

	public static function fromInput(array $query): self {
		$values = ScalarInput::query($query, self::schema());
		$types = $values['view'] === 'info' ? self::INFO : self::LOGS;
		$type = $values['type'] ?? (string)array_key_first($types);
		if (!array_key_exists($type, $types)) {
			throw new InvalidField('type', 'Select a type that belongs to the chosen view.');
		}
		return new self($values['device'] ?? null, $values['view'], $type);
	}

	public function label(): string {
		return ($this->view === 'info' ? self::INFO : self::LOGS)[$this->type];
	}
}
