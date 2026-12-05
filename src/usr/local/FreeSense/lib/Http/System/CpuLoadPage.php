<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\SystemStatus;

/**
 * Status > Graphs > CPU Load (the pinned status_graph_cpu.php): one CPU usage sample per request. The browser polls once a second
 * and draws the last two minutes. The sample is the one the dashboard shares (CpuUsage keeps the previous ticks), so a null `usage`
 * only means that no earlier sample exists yet.
 */
final readonly class CpuLoadPage implements PageReader {
	public const string PAGE = '/status/cpu-load';

	public function __construct(private SystemStatus $status = new SystemStatus()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$cpu = $this->status->cpu(time());
		return new ManagementResponse(200, ['data' => ['usage' => $cpu['usage'], 'user' => $cpu['user'], 'system' => $cpu['system'],
			'interrupt' => $cpu['interrupt'], 'cores' => count($cpu['cores']), 'time' => gmdate('c')]]);
	}
}
