<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;

/** Services > DHCPv6 Relay: the page's own command; the shared relay rules live in RelayForm. */
enum Relay6Form: string implements SystemCommand {
	case Save6 = 'saveDhcp6Relay';

	public function family(): int {
		return 6;
	}

	public function path(): string {
		return RelayForm::pathFor(6);
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcp6Relay;
	}

	public function schema(?DOMDocument $document = null): array {
		return RelayForm::schemaFor(6, $document);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return RelayForm::executeFor(6, $store, $values, $authorize);
	}
}
