<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;

/** Contract for a registered System command and its authorized configuration transaction. */
interface SystemCommand {
	public function path(): string;
	public function permission(): ApiPermission;
	public function schema(?DOMDocument $document = null): array;
	public function execute(ConfigurationStore $store, array $values, callable $authorize): array;
}
