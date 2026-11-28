<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\PppServer\L2tpForm;
use FreeSense\Http\PppServer\L2tpPage;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\Interfaces\PppForm;
use FreeSense\Http\Interfaces\PppLogPage;
use FreeSense\Http\PppServer\PppoeServerForm;
use FreeSense\Http\PppServer\PppoeServerPage;
use FreeSense\Http\Interfaces\PppPage;

/* The pages of capability D4 (PPP over mpd5) across Interfaces, Services, VPN and Status, kept in one registry. */
final class PppPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('interfaces-ppps', PppForm::PAGE, 'PPPs', 'Interfaces', 'Assignments', ApiPermission::Ppps, ApiPermission::PppEditor,
				'/assets/interfaces/ppps.js', PppForm::class, PppPage::class, ['/edit', '/edit/{id}'], PppForm::ID_PATTERN,
				['country' => 'text:2', 'provider' => 'text:128'], tabGroup: 'interfaces'),
			new PageDefinition('services-pppoe-server', PppoeServerForm::PAGE, 'PPPoE Server', 'Services', null, ApiPermission::PppoeServer,
				ApiPermission::PppoeServerEditor, '/assets/services/pppoe-server.js', PppoeServerForm::class, PppoeServerPage::class,
				['/edit', '/edit/{id}'], PppoeServerForm::ID_PATTERN),
			new PageDefinition('vpn-l2tp', L2tpForm::PAGE, 'Configuration', 'VPN', 'L2TP', ApiPermission::L2tp, null, '/assets/vpn/l2tp.js',
				L2tpForm::class, L2tpPage::class, tabGroup: 'vpn-l2tp'),
			new PageDefinition('vpn-l2tp-users', L2tpForm::USERS_PAGE, 'Users', 'VPN', 'L2TP', ApiPermission::L2tpUsers, null,
				'/assets/vpn/l2tp-users.js', null, L2tpPage::class, tabGroup: 'vpn-l2tp'),
			new PageDefinition('status-logs-vpn', PppLogPage::PAGE, 'PPPoE/L2TP Server', 'Status', 'System Logs', ApiPermission::PppLogs, null,
				'/assets/status/ppp-logs.js', null, PppLogPage::class, [], PageDefinition::DEFAULT_ID_PATTERN,
				['view' => 'enum:pppoe-logins|pppoe-service|l2tp-logins|l2tp-service', 'limit' => 'int:1:2000', 'filter' => 'text:64'], tabGroup: 'status-logs'),
		];
	}
}
