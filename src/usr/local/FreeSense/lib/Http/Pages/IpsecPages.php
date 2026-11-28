<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Ipsec\IpsecControlForm;
use FreeSense\Http\Ipsec\IpsecPage;
use FreeSense\Http\Ipsec\IpsecSettingsForm;
use FreeSense\Http\Ipsec\IpsecStatusPage;
use FreeSense\Http\Ipsec\IpsecTunnelForm;
use FreeSense\Http\PageDefinition;

/* The pages of capability D6 (IPsec over strongSwan): VPN > IPsec (four tabs) and Status > IPsec (four tabs), in one registry. */
final class IpsecPages {
	/** An ikeid or key index (digits), a 1.2 phase 2 uniqid (13 hex digits), or the catalogue's 32-hex identifier. */
	public const string ID_PATTERN = '[0-9]{1,5}|[a-f0-9]{13}|[a-f0-9]{32}';

	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('vpn-ipsec-tunnels', IpsecTunnelForm::PAGE, 'Tunnels', 'VPN', 'IPsec', ApiPermission::Ipsec, ApiPermission::IpsecPhase1,
				'/assets/vpn/ipsec-tunnels.js', IpsecTunnelForm::class, IpsecPage::class, ['/phase1/edit', '/phase1/edit/{id}', '/phase2/edit', '/phase2/edit/{id}'],
				self::ID_PATTERN, ['ikeid' => 'int:1:16000', 'dup' => 'int:1:16000', 'mobile' => 'enum:1'], tabGroup: 'vpn-ipsec'),
			new PageDefinition('vpn-ipsec-mobile', IpsecSettingsForm::MOBILE, 'Mobile Clients', 'VPN', 'IPsec', ApiPermission::IpsecMobile, null,
				'/assets/vpn/ipsec-mobile.js', null, IpsecPage::class, tabGroup: 'vpn-ipsec'),
			new PageDefinition('vpn-ipsec-keys', IpsecSettingsForm::KEYS, 'Pre-Shared Keys', 'VPN', 'IPsec', ApiPermission::IpsecKeys, ApiPermission::IpsecKeyEditor,
				'/assets/vpn/ipsec-keys.js', null, IpsecPage::class, ['/edit', '/edit/{id}'], self::ID_PATTERN, tabGroup: 'vpn-ipsec'),
			new PageDefinition('vpn-ipsec-settings', IpsecSettingsForm::ADVANCED, 'Advanced Settings', 'VPN', 'IPsec', ApiPermission::IpsecSettings, null,
				'/assets/vpn/ipsec-settings.js', null, IpsecPage::class, tabGroup: 'vpn-ipsec'),
			new PageDefinition('status-ipsec', IpsecControlForm::PAGE, 'Overview', 'Status', 'IPsec', ApiPermission::IpsecStatus, null,
				'/assets/status/ipsec.js', IpsecControlForm::class, IpsecStatusPage::class, tabGroup: 'status-ipsec'),
			new PageDefinition('status-ipsec-leases', IpsecControlForm::PAGE . '/leases', 'Leases', 'Status', 'IPsec', ApiPermission::IpsecLeases, null,
				'/assets/status/ipsec-leases.js', null, IpsecStatusPage::class, tabGroup: 'status-ipsec'),
			new PageDefinition('status-ipsec-sad', IpsecControlForm::PAGE . '/sad', 'SADs', 'Status', 'IPsec', ApiPermission::IpsecSad, null,
				'/assets/status/ipsec-sad.js', null, IpsecStatusPage::class, tabGroup: 'status-ipsec'),
			new PageDefinition('status-ipsec-spd', IpsecControlForm::PAGE . '/spd', 'SPDs', 'Status', 'IPsec', ApiPermission::IpsecSpd, null,
				'/assets/status/ipsec-spd.js', null, IpsecStatusPage::class, tabGroup: 'status-ipsec'),
		];
	}
}
