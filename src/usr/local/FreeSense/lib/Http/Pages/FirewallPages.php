<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\Firewall\VirtualIpForm;
use FreeSense\Http\Firewall\VirtualIpPage;

/* Core pages of the Firewall menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class FirewallPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('virtual-ips', VirtualIpForm::PAGE, 'Virtual IPs', 'Firewall', null,
				ApiPermission::VirtualIps, ApiPermission::VirtualIpEditor, '/assets/firewall/virtual-ips.js',
				VirtualIpForm::class, VirtualIpPage::class, ['/edit', '/edit/{id}']),
		];
	}
}
