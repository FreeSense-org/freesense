<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use JsonException;
use RuntimeException;

/**
 * Announces a gateway that goes down and comes back. It remembers the last known state of each gateway, so a monitor that
 * is merely unavailable, or a gateway with monitoring switched off, never produces a notice, and a gateway that stays
 * down is announced once.
 */
final readonly class GatewayAlarm {
	public const string STATE_FILE = '/var/db/freesense/gateway-alarm.json';
	public const string PAGE = '/status/gateways';
	private const array UP = ['healthy', 'warning'];
	private const array DOWN = ['high_latency', 'high_loss'];

	public function __construct(private Dispatcher $dispatcher, private string $stateFile = self::STATE_FILE) {}

	/**
	 * @param array<string,array{name:string,health:string}> $gateways the current reading of every monitored gateway by id
	 * @return list<string> the notices raised, as "id:up" or "id:down"
	 */
	public function observe(array $gateways): array {
		$before = $this->load();
		$after = [];
		$raised = [];
		foreach ($gateways as $id => $gateway) {
			$state = in_array($gateway['health'], self::UP, true) ? 'up' : (in_array($gateway['health'], self::DOWN, true) ? 'down' : ($before[$id] ?? null));
			if ($state === null) continue;
			$after[$id] = $state;
			if (($before[$id] ?? 'up') === $state) continue;
			$this->dispatcher->send($state === 'down' ? Severity::Warning : Severity::Info,
				$state === 'down' ? 'Gateway ' . $gateway['name'] . ' is down' : 'Gateway ' . $gateway['name'] . ' is up again',
				$state === 'down' ? 'The gateway monitor reports that gateway ' . $gateway['name'] . ' no longer answers reliably.'
					: 'The gateway monitor reports that gateway ' . $gateway['name'] . ' answers again.', 'gateway', self::PAGE);
			$raised[] = "$id:$state";
		}
		if ($after !== $before) $this->save($after);
		return $raised;
	}

	/** @return array<string,string> */
	private function load(): array {
		$text = @file_get_contents($this->stateFile, false, null, 0, 65536);
		try {
			$data = $text === false ? [] : json_decode($text, true, 3, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			return [];
		}
		return is_array($data) ? array_filter($data, static fn(mixed $state, mixed $id): bool => is_string($id) && in_array($state, ['up', 'down'], true), ARRAY_FILTER_USE_BOTH) : [];
	}

	private function save(array $state): void {
		$directory = dirname($this->stateFile);
		if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) throw new RuntimeException('Cannot create the gateway alarm directory.');
		$temporary = $directory . '/.gwalarm-' . bin2hex(random_bytes(6));
		if (file_put_contents($temporary, json_encode($state, JSON_THROW_ON_ERROR), LOCK_EX) === false || !chmod($temporary, 0600) || !rename($temporary, $this->stateFile)) {
			@unlink($temporary);
			throw new RuntimeException('Cannot save the gateway alarm state.');
		}
	}
}
