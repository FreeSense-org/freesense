<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Schedules\LocalTime;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use InvalidArgumentException;

/** Read operation of Firewall > Schedules: the saved schedules, whether each is active now and the rules using it. */
final readonly class SchedulePage implements PageReader {
	public function __construct(private ?int $now = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		try {
			$entries = Schedules::entries($document);
			$draft = Schedules::draft($document);
		} catch (InvalidArgumentException $error) {
			return ManagementResponse::error(409, 'invalid_configuration', $error->getMessage());
		}
		$local = LocalTime::of($document, $this->now ?? time());
		$usage = Schedules::usage($document);
		foreach ($draft['schedules'] as &$row) {
			$row['active'] = $entries[$row['name']]->activeAt($local);
			$row['rules'] = $usage[$row['name']] ?? [];
		}
		unset($row);
		return new ManagementResponse(200, ['data' => $draft + ['now' => $local->format('Y-m-d H:i'), 'timezone' => $local->getTimezone()->getName()]]);
	}
}
