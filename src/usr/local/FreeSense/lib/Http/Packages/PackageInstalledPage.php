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

/**
 * Read operation of System > Package Manager > Installed Packages: every installed package with its version, source, state against
 * the catalogues and what may be done to it. `available` is false where pkg cannot run (a development checkout).
 */
final readonly class PackageInstalledPage implements PageReader {
	public const string PAGE = '/system/packages';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array QUERY = ['info' => 'text:128', 'repository' => 'text:64'];

	public function __construct(private ?PackageManager $manager = null, private string $prefix = '/usr/local') {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== self::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$manager = $this->manager ?? PackageManager::standard();
		if (isset($query['info'])) {
			return PackageInfoReply::for($manager, $query['info'], $query['repository'] ?? '', new PackageRepositories($document));
		}
		$rows = $manager->installed();
		if ($rows === null) {
			return new ManagementResponse(200, ['data' => ['available' => false, 'rows' => [], 'job' => $manager->job()->status()]]);
		}
		$manage = [];
		foreach (PackageRegistration::installed($this->prefix) as $id => $registration) {
			$manage[$id] = $registration->pagePath ?? '/packages/' . $id;
		}
		foreach ($rows as &$row) {
			$key = str_replace('_', '-', strtolower(substr($row['name'], strlen('FreeSense-pkg-'))));
			$row['manage'] = $row['kind'] === 'optional' ? ($manage[$key] ?? null) : null;
		}
		unset($row);
		return new ManagementResponse(200, ['data' => ['available' => true, 'rows' => $rows, 'job' => $manager->job()->status()]]);
	}
}
