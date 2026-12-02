<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

/**
 * Where the console menu runs: the video or serial console that init starts (`ttyv0`, `ttyu0`), or the administrator's
 * own login session (`session`, started by the login shell /etc/rc.initial: SSH, as in 1.2).
 *
 * A session signed in before it got here (sshd with its key, password and second factor rules), so "Password protect the
 * console menu" does not ask again; it protects the physical console only, as in 1.2. The 1.2 actions work as they did,
 * factory reset, update and administrator password included (the session is UID 0 and has the shell of option 8). What
 * 2.0 ties to someone being at the machine is refused: WebUI pairing, two-factor off and the USB key.
 */
final readonly class ConsoleSession {
	public const array PHYSICAL_ONLY = ['3', 't', 'u'];

	private function __construct(public string $device, public bool $physical, public bool $video, private ConsoleText $text) {}

	/** @return ?self null for an argument that names no console */
	public static function fromArgument(string $argument, ConsoleText $text = new ConsoleText()): ?self {
		return match ($argument) {
			'ttyv0' => new self('/dev/ttyv0', true, true, $text),
			'ttyu0' => new self('/dev/cuau0', true, false, $text),
			'session' => new self('/dev/tty', false, false, $text),
			default => null,
		};
	}

	/** Whether the menu password applies: only to a console that init (process 1) started. */
	public function menuProtectable(int $parentProcess): bool {
		return $this->physical && $parentProcess === 1;
	}

	/** The message for a choice this console does not run, or null when it does. */
	public function refusal(string $choice): ?string {
		return !$this->physical && in_array(strtolower($choice), self::PHYSICAL_ONLY, true)
			? $this->text->t('This action needs the physical console (video or serial).') : null;
	}

	/**
	 * Marks the numbered actions this console does not run as unavailable.
	 * @param array<int, bool> $available
	 * @return array<int, bool>
	 */
	public function available(array $available): array {
		foreach ($available as $number => $enabled) {
			$available[$number] = $enabled && $this->refusal((string)$number) === null;
		}
		return $available;
	}

	/**
	 * Option 8. The physical console authenticates first; a signed-in administrator gets the shell, as in 1.2.
	 * @return list<string>
	 */
	public function maintenanceCommand(): array {
		return $this->physical ? ['/usr/bin/login'] : ['/bin/tcsh'];
	}
}
