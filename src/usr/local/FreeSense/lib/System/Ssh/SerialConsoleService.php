<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use FreeSense\System\ApplyStep;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\StepFailure;
use Throwable;

/**
 * The serial console as a FreeSense-owned loader drop-in (decision D1b-18): /boot/loader.conf is never rewritten. The file
 * exists only while the serial console is enabled. The loader reads it at the next start.
 */
final readonly class SerialConsoleService {
	public const string FILE = '/boot/loader.conf.d/freesense-console.conf';

	public function __construct(private string $root = '', private AtomicTextFile $files = new AtomicTextFile()) {}

	public static function render(SerialConsoleSettings $settings): string {
		return "# Managed by FreeSense (System > Advanced > Admin Access). Changes made here are overwritten.\n"
			. "boot_multicons=\"YES\"\nboot_serial=\"YES\"\n"
			. 'comconsole_speed="' . $settings->speed . "\"\n"
			. 'console="' . ($settings->primary === 'serial' ? 'comconsole,vidconsole' : 'vidconsole,comconsole') . "\"\n";
	}

	public function apply(SerialConsoleSettings $next): ApplyStep {
		$path = $this->root . self::FILE;
		try {
			if ($next->enabled) {
				$text = self::render($next);
				$this->files->write($path, $text);
				if ($this->files->read($path) !== $text) throw new StepFailure('read back');
			} elseif (is_file($path) && !unlink($path)) {
				throw new StepFailure('remove');
			}
		} catch (Throwable) {
			throw new StepFailure('The serial console settings could not be written.');
		}
		return new ApplyStep('serial', true, $next->enabled ? 'Serial console settings take effect after the next restart.' : 'Serial console is off after the next restart.');
	}
}
