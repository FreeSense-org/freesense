<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\BootEnvironments\BootEnvironmentProperties;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\BootEnvironments\ReleaseLock;
use RuntimeException;

/**
 * Read operation of System > Boot Environments: the environments with where each is active, and what the caller may do
 * with each, and the FreeSense metadata of each (health, version, origin, description; 1.2 freesense-be properties). `available` is
 * false on a system without ZFS boot environments, so the page can say so. An environment that is being prepared or waits for its
 * health check cannot be destroyed or renamed, as in 1.2.
 */
final readonly class BootEnvironmentPage implements PageReader {
	public function __construct(private ?BootEnvironmentService $service = null, private ?BootEnvironmentProperties $properties = null, private ?ReleaseLock $lock = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== BootEnvironmentForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$service = $this->service ?? BootEnvironmentService::standard();
		try {
			$list = $service->environments();
		} catch (RuntimeException) {
			return ManagementResponse::error(503, 'boot_environments_unavailable', 'The boot environment list could not be read.');
		}
		if ($list === null) {
			return new ManagementResponse(200, ['data' => ['available' => false, 'running' => null, 'environments' => []]]);
		}
		$properties = $list === [] ? [] : ($this->properties ?? BootEnvironmentProperties::standard())->all();
		$lock = $this->lock ?? ReleaseLock::standard();
		$running = null;
		$rows = [];
		foreach ($list as $environment) {
			$running = $environment->activeNow ? $environment->name : $running;
			$meta = $properties[$environment->name] ?? [];
			$pending = in_array($meta['health'] ?? '', ['pending', 'preparing'], true);
			$rows[] = ['name' => $environment->name, 'activeNow' => $environment->activeNow, 'activeReboot' => $environment->activeReboot,
				'activeOnce' => $environment->activeOnce, 'mountpoint' => $environment->mountpoint, 'space' => $environment->space,
				'spaceBytes' => $environment->spaceBytes(), 'created' => $environment->created, 'createdAt' => $environment->createdAt(),
				'nickname' => $environment->nickname, 'canDestroy' => !$pending && $service->destroyRefusal($environment) === null,
				'canRename' => !$pending && $service->renameRefusal($environment) === null, 'health' => $meta['health'] ?? null,
				'version' => $meta['version'] ?? ($environment->activeNow ? self::runningVersion() : null), 'origin' => $meta['origin'] ?? null,
				'description' => $meta['description'] ?? null, 'locked' => $lock->locks($environment, $meta['version'] ?? null)];
		}
		return new ManagementResponse(200, ['data' => ['available' => true, 'running' => $running, 'environments' => $rows]]);
	}

	/** The running system's version (/etc/version) for the running environment when it carries no version property. */
	private static function runningVersion(): ?string {
		$text = @file_get_contents('/etc/version', length: 129);
		$line = is_string($text) ? trim($text) : '';
		return preg_match('/\A[0-9A-Za-z][0-9A-Za-z._+~-]{0,63}\z/', $line) === 1 ? $line : null;
	}
}
