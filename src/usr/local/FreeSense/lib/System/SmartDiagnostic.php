<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Read S.M.A.R.T. data and run self-tests through smartmontools, when it is installed. */
final readonly class SmartDiagnostic {
	public const string SMARTCTL = '/usr/local/sbin/smartctl';
	private const int MAX_OUTPUT = 262144;
	private const int MAX_DRIVES = 32;
	private Closure $command;
	private Closure $installed;

	public function __construct(?Closure $command = null, ?Closure $installed = null, private SystemFacts $facts = new SystemInfo()) {
		$this->command = $command ?? CommandOutput::read(...);
		$this->installed = $installed ?? static fn(): bool => is_executable(self::SMARTCTL);
	}

	/** Disk names from kern.disks. An NVMe disk is addressed through its controller, as smartctl expects. */
	public static function parseDisks(string $sysctl): array {
		preg_match_all('/\b([a-z]+[0-9]+)\b/', $sysctl, $m);
		return array_slice(array_values(array_unique($m[1])), 0, self::MAX_DRIVES);
	}

	public static function controller(string $diskinfo): ?string {
		return preg_match('/^\s+(nvme[0-9]+)\s+#\s*Attachment/m', $diskinfo, $m) === 1 ? $m[1] : null;
	}

	/** @return list<string> */
	public function drives(): array {
		$list = $this->facts->sysctlOrNull('kern.disks');
		if ($list === null) {
			throw new RuntimeException('The drive list could not be read.');
		}
		$drives = [];
		foreach (self::parseDisks((string)$list) as $disk) {
			$info = ($this->command)(['/usr/sbin/diskinfo', '-v', '/dev/' . $disk], 4096);
			if ($info->exitCode !== 0 || trim($info->stdout) === '') continue;
			$drives[] = self::controller($info->stdout) ?? $disk;
		}
		return array_values(array_unique($drives));
	}

	private function smartctl(string $device, array $arguments): array {
		$argv = ['/usr/bin/timeout', '-k', '1', '30', self::SMARTCTL, ...$arguments, '/dev/' . $device];
		$result = ($this->command)($argv, self::MAX_OUTPUT);
		if ($result->exitCode === 126 || $result->exitCode === 127) {
			throw new RuntimeException('smartctl could not be started.');
		}
		$output = preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $result->stdout);
		if ($output === null || preg_match('//u', $output) !== 1) {
			throw new RuntimeException('smartctl returned text that is not UTF-8.');
		}
		return ['exitCode' => $result->exitCode, 'flags' => SmartReport::exitFlags($result->exitCode), 'output' => $output];
	}

	private function drive(string $device, array $drives): string {
		if (!in_array($device, $drives, true)) {
			throw new InvalidField('device', 'Select a listed drive.');
		}
		return $device;
	}

	public function read(SmartQuery $query): array {
		$installed = ($this->installed)();
		$drives = $this->drives();
		$data = ['installed' => $installed, 'drives' => $drives,
			'views' => ['info' => SmartQuery::INFO, 'logs' => SmartQuery::LOGS, 'tests' => SmartQuery::TESTS], 'result' => null];
		if ($query->device === null || !$installed) {
			return $data;
		}
		$device = $this->drive($query->device, $drives);
		$arguments = $query->view === 'info' ? ['-' . $query->type] : ['-l', $query->type];
		$run = $this->smartctl($device, $arguments);
		$data['result'] = ['device' => $device, 'view' => $query->view, 'type' => $query->type,
			'title' => $query->label() . ' of ' . $device] + $run + ['summary' => SmartReport::summarize($run['output'])];
		return $data;
	}

	/** Start a self-test, or abort the running ones when no type is given. The caller has authorized the write. */
	public function control(string $device, ?string $type): array {
		if (!($this->installed)()) {
			throw new RuntimeException('smartmontools is not installed.');
		}
		$device = $this->drive($device, $this->drives());
		if ($type !== null && !array_key_exists($type, SmartQuery::TESTS)) {
			throw new InvalidField('type', 'Select a listed test type.');
		}
		$run = $this->smartctl($device, $type === null ? ['-X'] : ['-t', $type]);
		return ['device' => $device, 'title' => $type === null ? 'Abort tests on ' . $device : SmartQuery::TESTS[$type] . ' on ' . $device] + $run;
	}
}
