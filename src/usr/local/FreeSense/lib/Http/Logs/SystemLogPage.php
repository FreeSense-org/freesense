<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\Logs\LogCatalog;
use FreeSense\System\Logs\LogDefinition;
use FreeSense\System\Logs\LogFilter;
use FreeSense\System\Logs\LogOverrides;
use FreeSense\System\Logs\LogPreferences;
use FreeSense\System\Logs\LogReader;

/**
 * Read operation of Status > System Logs for every log of the catalogue (pinned status_logs.php and the REST `GET /v1/logs/{name}`):
 * the `log` query field names the log, the others are the toolbar filters. The answer also lists the logs, so it is the REST index.
 */
final readonly class SystemLogPage implements PageReader {
	public const string PAGE = '/status/logs/system';
	public const string PATH = '/api/v1' . self::PAGE;
	/** The query fields of the page: the log and the pinned toolbar filters. */
	public const array QUERY = ['filter' => 'text:128', 'time' => 'text:128', 'process' => 'text:128', 'pid' => 'text:128', 'message' => 'text:128',
		'limit' => 'int:1:' . LogReader::MAX_ENTRIES];

	public function __construct(private LogCatalog $catalog = new LogCatalog(), private LogReader $reader = new LogReader()) {}

	/** The page's query specification: `log` is an enumeration of the catalogue. */
	public static function queryFields(?LogCatalog $catalog = null): array {
		return ['log' => 'enum:' . implode('|', ($catalog ?? new LogCatalog())->ids())] + self::QUERY;
	}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$log = $this->catalog->find($query['log'] ?? LogCatalog::DEFAULT);
		if ($log === null) return ManagementResponse::error(422, 'invalid_query', 'Choose one of the listed logs.');
		$result = self::view($this->reader, $log, $document, $query);
		if ($result instanceof ManagementResponse) return $result;
		$result['settings'] = LogOverrides::draft($document, $log->settings) + ['rotates' => $log->rotates, 'nginx' => $log->id === 'system',
			'order' => LogOverrides::ORDER, 'formats' => LogOverrides::DISPLAY, 'minEntries' => LogOverrides::MIN_ENTRIES, 'maxEntries' => LogOverrides::MAX_ENTRIES];
		$result['logs'] = array_map(fn(LogDefinition $item): array => ['id' => $item->id, 'label' => $item->label, 'family' => $item->family,
			'formats' => $item->formats(), 'endpoint' => self::PATH . '?log=' . $item->id, 'bytes' => $this->size($item)], $this->catalog->all());
		return new ManagementResponse(200, ['data' => $result]);
	}

	/**
	 * One log read with the page's filters and the log's display preferences: the answer a log page shares (System logs and Package logs).
	 * @return array<string,mixed>|ManagementResponse the reader result, or the 422 for a bad filter
	 */
	public static function view(LogReader $reader, LogDefinition $log, DOMDocument $document, array $query): array|ManagementResponse {
		$preferences = LogPreferences::forLog($document, $log);
		// The raw view filters on one expression, the formatted view on the fields; `filter` is the expression, or the message field when none is given.
		try {
			$filter = $preferences['raw'] && $log->kind !== LogDefinition::LOGINS ? LogFilter::from(['expression' => $query['filter'] ?? ''])
				: LogFilter::from(['time' => $query['time'] ?? '', 'process' => $query['process'] ?? '', 'pid' => $query['pid'] ?? '',
					'message' => ($query['message'] ?? '') !== '' ? $query['message'] : ($query['filter'] ?? '')]);
		} catch (\InvalidArgumentException $error) {
			return ManagementResponse::error(422, 'invalid_filter', $error->getMessage());
		}
		$limit = isset($query['limit']) ? (int)$query['limit'] : $preferences['limit'];
		$result = $reader->read($log, $limit, $preferences['newestFirst'], $preferences['raw'], $filter);
		$result['log'] = ['id' => $log->id, 'label' => $log->label, 'family' => $log->family, 'formats' => $log->formats(), 'clearable' => $log->clearable,
			'rotates' => $log->rotates];
		$result['display'] = $preferences;
		$result['filtered'] = $filter->active();
		return $result;
	}

	private function size(LogDefinition $log): ?int {
		clearstatcache(true, $log->file);
		return is_file($log->file) && !is_link($log->file) ? (int)filesize($log->file) : null;
	}
}
