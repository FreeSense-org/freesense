<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Channels;

use FreeSense\Notifications\ConfigSection;
use DOMDocument;

/**
 * The two sound switches of the page, stored in the `system` section as in the pinned release: `consolebell`
 * (the strings enabled/disabled, on when absent) and the flag `disablebeep`. A reader for `disablebeep` does not exist yet.
 */
final readonly class SoundSettings {
	public function __construct(public bool $consoleBell, public bool $disableBeep) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'system');
		return new self($section->text('consolebell') !== 'disabled', $section->flag('disablebeep'));
	}

	public static function fromFields(array $values): self {
		return new self($values['consolebell'], $values['disablebeep']);
	}

	public function write(DOMDocument $document): void {
		$section = ConfigSection::create($document, 'system');
		$section->set('consolebell', $this->consoleBell ? 'enabled' : 'disabled');
		$section->setFlag('disablebeep', $this->disableBeep);
	}

	public function view(): array {
		return ['consolebell' => $this->consoleBell, 'disablebeep' => $this->disableBeep];
	}
}
