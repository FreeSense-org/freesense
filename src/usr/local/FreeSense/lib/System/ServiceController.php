<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * Start, stop or restart one catalogued service through its owner command (Status > Services and the dashboard widget,
 * the pinned service_control_start/stop and restart). The state is read back from the owner afterwards: an action
 * counts only when the service ends in the state the action asks for.
 */
final readonly class ServiceController {
	private const int TIMEOUT = 90;

	private Closure $run;
	private ServiceInventory $inventory;

	/** @param ?Closure(list<string>, int): CommandOutput $run runs one command vector with an output limit, as CommandOutput::read does */
	public function __construct(?Closure $run = null, ?ServiceInventory $inventory = null) {
		$this->run = $run ?? CommandOutput::read(...);
		$this->inventory = $inventory ?? new ServiceInventory($run);
	}

	/**
	 * @return string the state the service is in afterwards: running or stopped
	 * @throws InvalidArgumentException the service or action is not offered
	 * @throws RuntimeException a command failed or the service did not reach the requested state
	 */
	public function control(string $id, string $action): string {
		if (!ServiceCatalog::known($id) || !in_array($action, ServiceCatalog::ACTIONS, true)) {
			throw new InvalidArgumentException('Select an available service action.');
		}
		$commands = ServiceCatalog::commands($id, $action);
		if ($commands === []) {
			throw new InvalidArgumentException('This service does not offer that action.');
		}
		foreach ($commands as $argv) {
			// -f: a restarted daemon must outlive the time limit.
			$result = ($this->run)(['/usr/bin/timeout', '-f', '-k', '5', (string)self::TIMEOUT, ...$argv], 65536);
			// A stop of something already stopped is not a failure; a failed start or restart is.
			if ($result->exitCode !== 0 && $action !== 'stop') {
				throw new RuntimeException('The service command failed.');
			}
		}
		$state = $this->inventory->observe($id);
		$wanted = $action === 'stop' ? ['stopped', 'disabled'] : ['running', 'degraded'];
		if (!in_array($state, $wanted, true)) {
			throw new RuntimeException('Service state did not match the requested action.');
		}
		return $action === 'stop' ? 'stopped' : 'running';
	}
}
