<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\System\Logs\LogDefinition;
use FreeSense\System\Logs\LogReader;

/**
 * Read operation of Status > System Logs > Packages (pinned status_logs_packages.php): the log of an installed Optional Package that
 * declares one (`logs` of its registration). `pkg` names the package, the first one is shown without it. Filters and display follow the
 * System logs. The answer lists every package with a log, so it is the tab strip of the page.
 */
final readonly class PackageLogPage implements PageReader {
	public const string PAGE = '/status/logs/packages';
	public const string PATH = '/api/v1' . self::PAGE;
	public const string DIRECTORY = '/var/log';
	public const array QUERY = ['pkg' => 'text:48'] + SystemLogPage::QUERY;

	public function __construct(private string $prefix = '/usr/local', private string $directory = self::DIRECTORY, private LogReader $reader = new LogReader()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$logs = [];
		foreach (PackageRegistration::installed($this->prefix) as $id => $registration) {
			if ($registration->logs !== null) {
				$logs[$id] = new LogDefinition($id, $registration->logs['label'], $this->directory . '/' . $registration->logs['file'], str_replace('-', '_', $id) . '_settings',
					'package', clearable: false);
			}
		}
		ksort($logs);
		$list = array_map(static fn(LogDefinition $log): array => ['id' => $log->id, 'label' => $log->label], array_values($logs));
		if ($logs === []) return new ManagementResponse(200, ['data' => ['packages' => [], 'log' => null]]);
		$log = $logs[$query['pkg'] ?? array_key_first($logs)] ?? null;
		if ($log === null) return ManagementResponse::error(422, 'invalid_query', 'Choose one of the listed packages.');
		$result = SystemLogPage::view($this->reader, $log, $document, $query);
		if ($result instanceof ManagementResponse) return $result;
		$result['packages'] = $list;
		return new ManagementResponse(200, ['data' => $result]);
	}
}
