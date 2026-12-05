<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\OpenVpn\OpenVpnClientForm;
use FreeSense\Http\OpenVpn\OpenVpnOverrideForm;
use FreeSense\Http\OpenVpn\OpenVpnPage;
use FreeSense\Http\OpenVpn\OpenVpnServerForm;
use FreeSense\Http\OpenVpn\OpenVpnStatusForm;
use FreeSense\Http\OpenVpn\OpenVpnStatusPage;
use FreeSense\Http\OpenVpn\OpenVpnWizardForm;
use FreeSense\Http\OpenVpn\OpenVpnWizardPage;
use FreeSense\Http\PageDefinition;

/* The pages of capability D5 (OpenVPN): the three VPN > OpenVPN tabs and Status > OpenVPN, kept in one registry. */
final class OpenVpnPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('vpn-openvpn-servers', OpenVpnServerForm::PAGE, 'Servers', 'VPN', 'OpenVPN', ApiPermission::OpenVpnServers, null,
				'/assets/vpn/openvpn-servers.js', OpenVpnServerForm::class, OpenVpnPage::class, tabGroup: 'vpn-openvpn'),
			new PageDefinition('vpn-openvpn-clients', OpenVpnClientForm::PAGE, 'Clients', 'VPN', 'OpenVPN', ApiPermission::OpenVpnClients, null,
				'/assets/vpn/openvpn-clients.js', OpenVpnClientForm::class, OpenVpnPage::class, tabGroup: 'vpn-openvpn'),
			new PageDefinition('vpn-openvpn-csc', OpenVpnOverrideForm::PAGE, 'Client Specific Overrides', 'VPN', 'OpenVPN', ApiPermission::OpenVpnOverrides, null,
				'/assets/vpn/openvpn-csc.js', OpenVpnOverrideForm::class, OpenVpnPage::class, tabGroup: 'vpn-openvpn'),
			new PageDefinition('vpn-openvpn-wizard', OpenVpnWizardForm::PAGE, 'Wizards', 'VPN', 'OpenVPN', ApiPermission::OpenVpnWizard, null,
				'/assets/vpn/openvpn-wizard.js', OpenVpnWizardForm::class, OpenVpnWizardPage::class, tabGroup: 'vpn-openvpn'),
			new PageDefinition('status-openvpn', OpenVpnStatusForm::PAGE, 'OpenVPN', 'Status', null, ApiPermission::OpenVpnStatus, null,
				'/assets/status/openvpn.js', OpenVpnStatusForm::class, OpenVpnStatusPage::class),
		];
	}
}
