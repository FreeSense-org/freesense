<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\CommandOutput;
use RuntimeException;

/** Diagnostics > Limiter Info: what dummynet runs (`dnctl pipe|sched|queue show`), the captive portal's pipes included. */
final readonly class LimiterInfoPage implements PageReader {
	public const string PAGE = '/diagnostics/limiter-info';
	private const int MAX_BYTES = 262144;

	/** @param ?Closure(list<string>):?string $run */
	public function __construct(private ?Closure $run = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$sections = [];
		foreach (['limiters' => 'pipe', 'schedulers' => 'sched', 'queues' => 'queue'] as $section => $kind) {
			$sections[$section] = $this->show($kind);
		}
		return new ManagementResponse(200, ['data' => $sections]);
	}

	/** Null when dummynet cannot be read (module not loaded). */
	private function show(string $kind): ?string {
		$argv = ['/sbin/dnctl', $kind, 'show'];
		if ($this->run !== null) return ($this->run)($argv);
		try {
			$result = CommandOutput::read($argv, self::MAX_BYTES, ['LC_ALL' => 'C', 'PATH' => '/sbin:/bin']);
		} catch (RuntimeException) {
			return null;
		}
		return $result->exitCode === 0 ? $result->stdout : null;
	}
}
