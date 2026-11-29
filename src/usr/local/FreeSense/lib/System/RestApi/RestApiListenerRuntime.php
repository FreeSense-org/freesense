<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

/** The web server process of each listener; RestApiListenerService writes its files, this starts and stops it. */
interface RestApiListenerRuntime {
	public function running(string $id): bool;

	/**
	 * Start the server of a listener with the written configuration and wait until it listens.
	 * @param list<string> $addresses
	 * @throws \RuntimeException with an operator-facing reason when it cannot start
	 */
	public function start(string $id, string $config, array $addresses, int $port): void;

	public function stop(string $id): void;
}
