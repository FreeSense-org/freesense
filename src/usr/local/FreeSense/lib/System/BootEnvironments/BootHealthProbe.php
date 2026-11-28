<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/**
 * What the first boot of an updated environment must show (the 2.0 form of 1.2's xmllint, php-fpm and pfctl checks): the
 * configuration loads, the packet filter is enabled with a loaded rule set, and the WebUI answers when it is enabled. Each check is
 * read-only; nothing is started or stopped.
 */
final readonly class BootHealthProbe {
	public const string PFCTL = '/sbin/pfctl';
	public const string MANAGEMENT = '/usr/local/sbin/freesense-management-service';

	/** @param Closure(list<string>,int):CommandOutput $command */
	public function __construct(private ConfigurationStore $store, private Closure $command) {}

	public static function standard(ConfigurationStore $store): self {
		return new self($store, CommandOutput::read(...));
	}

	/** @return list<string> the reasons the system is not healthy right now; empty when it is */
	public function __invoke(): array {
		$reasons = [];
		try {
			$this->store->document();
		} catch (Throwable) {
			$reasons[] = 'The configuration does not load.';
		}
		$info = $this->read([self::PFCTL, '-s', 'info']);
		$rules = $this->read([self::PFCTL, '-s', 'rules']);
		if ($info === null || preg_match('/^Status: Enabled\b/m', $info) !== 1 || $rules === null || trim($rules) === '') {
			$reasons[] = 'The packet filter is not enabled with a rule set.';
		}
		$web = $this->read([self::MANAGEMENT, 'webui-status']);
		if ($web === null || (preg_match('/^state=active$/m', $web) === 1 && preg_match('/^running=yes$/m', $web) !== 1)) {
			$reasons[] = 'The WebUI is enabled but does not run.';
		}
		return $reasons;
	}

	/** @param list<string> $argv */
	private function read(array $argv): ?string {
		try {
			$result = ($this->command)($argv, 262144);
		} catch (RuntimeException) {
			return null;
		}
		return $result->exitCode === 0 ? $result->stdout : null;
	}
}
