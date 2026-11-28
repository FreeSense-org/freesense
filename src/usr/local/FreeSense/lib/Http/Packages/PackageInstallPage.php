<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Packages\PackageManager;
use FreeSense\System\Packages\PackageRepositories;
use FreeSense\Validation\InvalidField;

/**
 * Read operation of System > Package Manager > Install: the state and log of the one background job (polled from a byte offset) and,
 * when an operation and package are named and no job runs, pkg's plan for it with the reasons it would be refused. The plan is a
 * review only; the operation starts with `startPackageOperation`.
 */
final readonly class PackageInstallPage implements PageReader {
	public const array QUERY = ['operation' => 'enum:install|reinstall|upgrade|remove', 'name' => 'text:128', 'repository' => 'text:64', 'offset' => 'int:0:999999999999999'];

	public function __construct(private ?PackageManager $manager = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== PackageInstallForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$manager = $this->manager ?? PackageManager::standard();
		$job = $manager->job();
		$status = $job->status();
		$data = ['status' => $status, 'log' => $job->log((int)($query['offset'] ?? 0)), 'review' => null];
		if (isset($query['operation']) && $status['state'] !== 'running') {
			try {
				$review = $manager->review($query['operation'], $query['name'] ?? '', $query['repository'] ?? '', new PackageRepositories($document));
				unset($review['argv']);
				$data['review'] = $review + ['operation' => $query['operation'], 'name' => $query['name']];
			} catch (InvalidField|DomainException $error) {
				$data['review'] = ['operation' => $query['operation'], 'name' => $query['name'] ?? '', 'repository' => $query['repository'] ?? '',
					'plan' => ['new' => [], 'changed' => [], 'removed' => []],
					'reasons' => [$error->getMessage()], 'ok' => false];
			}
		}
		return new ManagementResponse(200, ['data' => $data]);
	}
}
