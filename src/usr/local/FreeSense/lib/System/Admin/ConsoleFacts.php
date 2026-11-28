<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Admin;

use Closure;
use FreeSense\System\Native\SystemInfo;
use Throwable;

/** The primary console the running system booted with, used as the default of the Primary Console choice. */
final readonly class ConsoleFacts {
	/** @param Closure(): ?string $kenv the `console` loader variable, or null when it is unknown */
	public function __construct(private Closure $kenv) {}

	public static function standard(): self {
		return new self(static fn(): ?string => (new SystemInfo())->kenvOrNull('console'));
	}

	/** The first console of the list is the active primary one: `serial` for comconsole, otherwise `video`. */
	public function primary(): string {
		try {
			$list = ($this->kenv)();
		} catch (Throwable) {
			return 'video';
		}
		return is_string($list) && explode(',', $list)[0] === 'comconsole' ? 'serial' : 'video';
	}
}
