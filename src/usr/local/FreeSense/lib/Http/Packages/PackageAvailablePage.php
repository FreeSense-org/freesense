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
use RuntimeException;

/**
 * Read operation of System > Package Manager > Available Packages: the catalogue of the configured, enabled repositories, searched
 * and paged here because a repository can list tens of thousands of packages. Only the page asked for leaves the appliance.
 */
final readonly class PackageAvailablePage implements PageReader {
	public const string PAGE = '/system/packages/available';
	public const string PATH = '/api/v1' . self::PAGE;
	public const int PAGE_SIZE = 50;
	public const array QUERY = ['q' => 'text:64', 'repository' => 'text:64', 'state' => 'enum:available|installed|update', 'page' => 'int:1:100000', 'info' => 'text:128'];

	public function __construct(private ?PackageManager $manager = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== self::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$manager = $this->manager ?? PackageManager::standard();
		$repos = new PackageRepositories($document);
		if (isset($query['info'])) {
			return PackageInfoReply::for($manager, $query['info'], $query['repository'] ?? '', $repos);
		}
		$sources = $manager->sources($repos);
		$repository = $query['repository'] ?? '';
		if ($repository !== '' && !in_array($repository, $sources, true)) {
			return ManagementResponse::error(422, 'invalid_fields', 'Choose a configured, enabled repository.');
		}
		try {
			$installed = [];
			foreach ($manager->catalog()->installed() as $row) {
				$installed[$row['name']] = ['version' => $row['version'], 'status' => $row['status']];
			}
			$all = $manager->catalog()->available($repository === '' ? $sources : [$repository], $installed);
		} catch (RuntimeException) {
			return new ManagementResponse(200, ['data' => ['available' => false, 'repositories' => $sources, 'rows' => [], 'total' => 0, 'page' => 1,
				'pages' => 1, 'counts' => ['all' => 0, 'installed' => 0, 'updates' => 0]]]);
		}
		$counts = ['all' => count($all), 'installed' => count(array_filter($all, static fn(array $row): bool => $row['state'] !== 'available')),
			'updates' => count(array_filter($all, static fn(array $row): bool => $row['state'] === 'update'))];
		$term = strtolower(trim($query['q'] ?? ''));
		$state = $query['state'] ?? '';
		$rows = array_values(array_filter($all, static fn(array $row): bool => ($state === '' || $row['state'] === $state)
			&& ($term === '' || str_contains(strtolower($row['name'] . ' ' . $row['comment']), $term))));
		$pages = max(1, (int)ceil(count($rows) / self::PAGE_SIZE));
		$page = min((int)($query['page'] ?? 1), $pages);
		return new ManagementResponse(200, ['data' => ['available' => true, 'repositories' => $sources, 'rows' => array_slice($rows, ($page - 1) * self::PAGE_SIZE, self::PAGE_SIZE),
			'total' => count($rows), 'page' => $page, 'pages' => $pages, 'counts' => $counts, 'job' => $manager->job()->status()]]);
	}
}
