<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Packages\PackageManager;
use FreeSense\System\Packages\PackageRepositories;
use FreeSense\System\Packages\PackageRepository;

/**
 * Read operation of System > Package Manager > Repositories: the repositories FreeSense ships, the custom ones in priority order with
 * the fingerprint of their key (never the key itself), and the FreeBSD switch. Priorities are computed, never stored.
 */
final readonly class PackageRepositoriesPage implements PageReader {
	private const array LABELS = ['FreeSense' => 'FreeSense system', 'FreeSense-packages' => 'FreeSense optional packages', 'FreeSense-mirror' => 'FreeSense mirror'];

	public function __construct(private ?PackageManager $manager = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== PackageRepositoryForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$manager = $this->manager ?? PackageManager::standard();
		$repos = new PackageRepositories($document);
		$list = $repos->all();
		$priorities = PackageRepository::priorities($list);
		$system = array_map(static fn(array $repo): array => $repo + ['descr' => self::LABELS[$repo['name']] ?? $repo['name']], $manager->systemRepositories()->all());
		$custom = array_map(static fn(PackageRepository $repo): array => ['id' => $repo->id, 'name' => $repo->name, 'descr' => $repo->descr, 'url' => $repo->url,
			'signatureType' => $repo->signatureType, 'fingerprint' => $repo->fingerprint(), 'priority' => $priorities[$repo->name], 'enabled' => $repo->enable], $list);
		return new ManagementResponse(200, ['data' => ['revision' => $repos->revision(), 'system' => $system, 'custom' => $custom,
			'freebsd' => ['name' => PackageRepository::FREEBSD, 'enabled' => $repos->freebsdEnabled(), 'priority' => PackageRepository::PRIORITY_FREEBSD],
			'max' => PackageRepository::MAX_CUSTOM, 'job' => $manager->job()->status()]]);
	}
}
