<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/** Disposable loopback HTTP fixture. The router, query parser, scanner and response are shared with the appliance. */
use FreeSense\Firewall\Diagnostics\StateFilter;
use FreeSense\Firewall\Diagnostics\StateTable;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRouter;
use FreeSense\System\Native\PfFacts;

$prefix = dirname(__DIR__, 2);
require $prefix . '/FreeSense/autoload.php';

/** The kernel state list as the helper returns it: the JSON rows of /check/state-records. Nothing else is answered. */
final class RecordedPfFacts implements PfFacts {
	public function pfStates(?int $limit = null): array {
		file_put_contents('/check/state-reads', "1\n", FILE_APPEND);
		try {
			$rows = json_decode((string)file_get_contents('/check/state-records'), true, 16, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			throw new RuntimeException('The system query returned invalid data.');
		}
		if (!is_array($rows) || !array_is_list($rows)) {
			throw new RuntimeException('Unexpected packet filter reply.');
		}
		$shown = array_slice($rows, 0, $limit ?? 5000);
		return ['states' => $shown, 'total' => count($rows), 'truncated' => count($shown) < count($rows)];
	}

	public function pfStatus(): array { throw new LogicException('Not recorded.'); }
	public function pfTables(): array { throw new LogicException('Not recorded.'); }
	public function pfTable(string $name): array { throw new LogicException('Not recorded.'); }
	public function pfLimits(): array { throw new LogicException('Not recorded.'); }
	public function pfTimeouts(): array { throw new LogicException('Not recorded.'); }
	public function pfInterfaces(?string $name = null): array { throw new LogicException('Not recorded.'); }
	public function pfRules(): array { throw new LogicException('Not recorded.'); }
	public function pfLabels(): array { throw new LogicException('Not recorded.'); }
	public function pfSources(): array { throw new LogicException('Not recorded.'); }
	public function pfQueues(): array { throw new LogicException('Not recorded.'); }
	public function pfAnchors(): array { throw new LogicException('Not recorded.'); }
	public function pfEthernet(): array { throw new LogicException('Not recorded.'); }
}

$read = static fn(StateFilter $filter): array => (new StateTable(facts: new RecordedPfFacts()))->read($filter);
try {
	$response = (new ManagementRouter($prefix, getenv('FREESENSE_CONFIG_DIR'), '', '', 0, $read))->dispatch($_SERVER);
} catch (FormError $error) {
	$response = $error->response();
} catch (Throwable) {
	$response = ManagementResponse::error(503, 'unavailable', 'The management service is unavailable.');
}
$response->send();
