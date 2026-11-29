<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Shaper\AltqCapability;
use FreeSense\Firewall\Shaper\QueueStatistics;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use InvalidArgumentException;
use RuntimeException;

/** Status > Queues: the running ALTQ queues and their counters. */
final readonly class QueueStatusPage implements PageReader {
	public const string PAGE = '/status/queues';

	public function __construct(private QueueStatistics $statistics = new QueueStatistics()) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		try {
			$shapers = ShaperDocument::shapers($document);
		} catch (InvalidArgumentException $error) {
			return ManagementResponse::error(409, 'invalid_configuration', $error->getMessage());
		}
		$interfaces = [];
		foreach ($shapers as $role => $shaper) {
			$device = AltqCapability::device($document, $role);
			if ($device !== null) {
				$descr = $document->getElementsByTagName($role)->item(0)?->getElementsByTagName('descr')->item(0)?->textContent ?? '';
				$interfaces[$device] = ['role' => $role, 'name' => $descr !== '' ? $descr : strtoupper($role)];
			}
		}
		$data = ['configured' => $shapers !== [], 'interfaces' => (object)$interfaces, 'time' => microtime(true), 'queues' => [], 'error' => null];
		if ($shapers !== []) {
			try {
				$data['queues'] = $this->statistics->read();
			} catch (RuntimeException $error) {
				$data['error'] = $error->getMessage();
			}
		}
		return new ManagementResponse(200, ['data' => $data]);
	}
}
