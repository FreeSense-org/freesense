<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use DomainException;
use RuntimeException;
use Throwable;

/**
 * The boot environments System Update creates by itself (1.2 `be_pkg_upgrade`): a recursive clone of the running environment named
 * `update-<UTC stamp>` that the update installs into, marked `origin=automatic`, `health=preparing` and `rollback=<running>`, and the
 * retention rule that keeps at most `retention_auto` of them. A clone whose update failed (`health=failed`) is removed by the next
 * preparation, so failures do not pile up. Manual environments, environments a boot uses and environments that are
 * still being prepared or waiting for their health check are never removed.
 */
final readonly class AutomaticEnvironments {
	public const string PREFIX = 'update-';
	public const string AUTOMATIC = 'automatic';
	public const array PROTECTED_HEALTH = ['preparing', 'pending'];

	/** @param Closure():int $clock */
	public function __construct(private BootEnvironmentService $service, private BootEnvironmentProperties $properties, private Closure $clock) {}

	public static function standard(): self {
		return new self(BootEnvironmentService::standard(), BootEnvironmentProperties::standard(), static fn(): int => time());
	}

	/**
	 * Destroy the automatic environments whose update failed and that no boot uses (not the running one, not the one for the next
	 * boot, not a trial). Environments still preparing or waiting for their health check carry another health value and stay.
	 * @return list<string> the destroyed names
	 */
	public function removeFailed(): array {
		$properties = $this->properties->all();
		$destroyed = [];
		foreach ($this->service->environments() ?? [] as $environment) {
			$meta = $properties[$environment->name] ?? [];
			if (($meta['origin'] ?? '') === self::AUTOMATIC && ($meta['health'] ?? '') === 'failed' && !$environment->inUse()) {
				$this->service->destroy($environment->name);
				$destroyed[] = $environment->name;
			}
		}
		return $destroyed;
	}

	/**
	 * Destroy the oldest automatic environments so that at most $keep remain.
	 * @return list<string> the destroyed names
	 */
	public function prune(int $keep): array {
		$list = $this->service->environments() ?? [];
		$properties = $this->properties->all();
		$candidates = [];
		foreach ($list as $environment) {
			$meta = $properties[$environment->name] ?? [];
			if (($meta['origin'] ?? '') !== self::AUTOMATIC || $environment->inUse() || in_array($meta['health'] ?? '', self::PROTECTED_HEALTH, true)) {
				continue;
			}
			$time = isset($meta['created']) ? strtotime($meta['created']) : false;
			$candidates[$environment->name] = $time === false ? ($environment->createdAt() ?? 0) : $time;
		}
		arsort($candidates);
		$destroyed = [];
		foreach (array_slice(array_keys($candidates), max(0, $keep)) as $name) {
			$this->service->destroy($name);
			$destroyed[] = $name;
		}
		return $destroyed;
	}

	/**
	 * Make room under the retention rule, then clone the running environment for an update.
	 * @return array{name:string,rollback:string,pruned:list<string>,failed:list<string>}
	 * @throws DomainException|RuntimeException
	 */
	public function prepare(BootEnvironmentSettings $settings): array {
		$list = $this->service->environments() ?? throw new DomainException('Boot environments need ZFS.');
		$running = null;
		foreach ($list as $environment) {
			$running = $environment->activeNow ? $environment->name : $running;
		}
		if ($running === null) {
			throw new DomainException('The running boot environment is unknown.');
		}
		$failed = $this->removeFailed();
		$pruned = $this->prune($settings->retentionAuto - 1);
		$names = array_values(array_diff(array_map(static fn(BootEnvironment $each): string => $each->name, $list), $failed));
		$now = ($this->clock)();
		$base = self::PREFIX . gmdate('Ymd-His', $now);
		$name = $base;
		for ($n = 2; in_array($name, $names, true) && $n < 100; ++$n) {
			$name = $base . '-' . $n;
		}
		$this->service->create($name);
		try {
			$this->properties->set($name, 'origin', self::AUTOMATIC);
			$this->properties->set($name, 'created', gmdate('Y-m-d\TH:i:s\Z', $now));
			$this->properties->set($name, 'health', 'preparing');
			$this->properties->set($name, 'rollback', $running);
			$this->properties->set($name, 'verifydeadline', (string)$settings->healthTimeout);
		} catch (Throwable $error) {
			try {
				$this->service->destroy($name);
			} catch (Throwable) {
				// The original failure is the one to report; a left-over clone is visible on the page.
			}
			throw new RuntimeException('The update boot environment could not be prepared.', 0, $error);
		}
		return ['name' => $name, 'rollback' => $running, 'pruned' => $pruned, 'failed' => $failed];
	}
}
