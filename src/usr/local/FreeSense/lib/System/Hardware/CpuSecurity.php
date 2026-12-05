<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Hardware;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Performance\KernelModules;
use RuntimeException;

/**
 * The rows of the pinned System Information widget about the CPU: microcode revision, kernel page-table isolation, the MDS
 * mitigation and the hardware crypto in use. Every reading that is not available is null.
 */
final readonly class CpuSecurity {
	/** The crypto modules the status line names, in the order shown. */
	public const array CRYPTO = ['aesni', 'ossl', 'ipsecmb', 'qat', 'ccp', 'ccr'];

	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command @param ?Closure(string): ?bool $loaded */
	public function __construct(private SystemFacts $facts, ?Closure $command = null, private ?Closure $loaded = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/**
	 * Microcode revision from the processor's patch-level register (MSR 0x8b): the high word on Intel, the low word on AMD.
	 * Needs the cpuctl device, so it stays null where that is not available.
	 */
	public function microcode(string $model): ?string {
		try {
			$result = ($this->command)(['/usr/sbin/cpucontrol', '-m', '0x8b', '/dev/cpuctl0']);
		} catch (RuntimeException) {
			return null;
		}
		if ($result->exitCode !== 0 || preg_match('/MSR 0x8b: 0x([0-9a-f]{8}) 0x([0-9a-f]{8})/i', $result->stdout, $match) !== 1) {
			return null;
		}
		$word = stripos($model, 'AMD') !== false || stripos($model, 'Hygon') !== false ? $match[2] : $match[1];
		return preg_match('/\A0+\z/', $word) === 1 ? null : '0x' . strtolower(ltrim($word, '0'));
	}

	/** @return array{microcode:?string,pti:?string,mds:?string,crypto:list<string>} */
	public function read(): array {
		$text = function (string $name): ?string {
			$value = $this->facts->sysctlOrNull($name);
			return (is_int($value) || is_string($value)) && trim((string)$value) !== '' ? trim((string)$value) : null;
		};
		$pti = $text('vm.pmap.pti');
		$loaded = $this->loaded ?? (new KernelModules())->loaded(...);
		$crypto = [];
		foreach (self::CRYPTO as $module) {
			try {
				if ($loaded($module) === true) {
					$crypto[] = $module;
				}
			} catch (RuntimeException) {
				break;
			}
		}
		return ['microcode' => $this->microcode($text('hw.model') ?? ''), 'pti' => $pti === null ? null : ($pti === '1' ? 'enabled' : 'disabled'),
			'mds' => $text('hw.mds_disable_state'), 'crypto' => $crypto];
	}
}
