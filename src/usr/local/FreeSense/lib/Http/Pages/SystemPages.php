<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\System\AdminAccessForm;
use FreeSense\Http\System\AdminAccessPage;
use FreeSense\Http\System\AdvancedNetworkForm;
use FreeSense\Http\System\AdvancedNetworkPage;
use FreeSense\Http\Update\BootEnvironmentForm;
use FreeSense\Http\Update\BootEnvironmentPage;
use FreeSense\Http\Update\BootEnvironmentSettingsForm;
use FreeSense\Http\Update\BootEnvironmentSettingsPage;
use FreeSense\Http\Accounts\AuthServerForm;
use FreeSense\Http\Accounts\AuthServerPage;
use FreeSense\Http\Accounts\TwoFactorPage;
use FreeSense\Http\Accounts\AuthSettingsForm;
use FreeSense\Http\Accounts\AuthSettingsPage;
use FreeSense\Http\System\GeneralSetupForm;
use FreeSense\Http\System\GeneralSetupPage;
use FreeSense\Http\System\SetupGuideForm;
use FreeSense\Http\System\SetupGuidePage;
use FreeSense\Http\System\MiscSettingsForm;
use FreeSense\Http\System\MiscSettingsPage;
use FreeSense\Http\System\NotificationForm;
use FreeSense\Http\System\NotificationPage;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\Firewall\PfOptionsForm;
use FreeSense\Http\Firewall\PfOptionsPage;
use FreeSense\Http\System\HaSyncForm;
use FreeSense\Http\System\HaSyncPage;
use FreeSense\Http\System\RestApiExplorerPage;
use FreeSense\Http\System\RestApiListenersPage;
use FreeSense\Http\System\RestApiSettingsForm;
use FreeSense\Http\System\RestApiSettingsPage;
use FreeSense\Http\System\PerformanceForm;
use FreeSense\Http\System\PerformancePage;
use FreeSense\Http\System\SystemTunableForm;
use FreeSense\Http\System\SystemTunablesPage;
use FreeSense\Http\Update\SystemUpdateForm;
use FreeSense\Http\Update\SystemUpdatePage;
use FreeSense\Http\Update\UpdateSettingsForm;
use FreeSense\Http\Update\UpdateSettingsPage;

/* Core pages of the System menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class SystemPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('setup-guide', SetupGuideForm::PAGE, 'Setup Guide', 'System', null,
				ApiPermission::SetupGuide, null, '/assets/system/setup-guide.js',
				SetupGuideForm::class, SetupGuidePage::class),
			new PageDefinition('general-setup', GeneralSetupForm::PAGE, 'General Setup', 'System', null,
				ApiPermission::GeneralSetup, null, '/assets/system/general-setup.js',
				GeneralSetupForm::class, GeneralSetupPage::class),
			new PageDefinition('system-advanced-network', AdvancedNetworkForm::PAGE, 'Networking', 'System', 'Advanced',
				ApiPermission::AdvancedNetwork, null, '/assets/system/advanced-network.js',
				AdvancedNetworkForm::class, AdvancedNetworkPage::class, tabGroup: 'system-advanced'),
			new PageDefinition('system-advanced-performance', PerformanceForm::PAGE, 'Performance', 'System', 'Advanced',
				ApiPermission::AdvancedPerformance, null, '/assets/system/performance.js',
				PerformanceForm::class, PerformancePage::class, tabGroup: 'system-advanced'),
			new PageDefinition('system-advanced-firewall', PfOptionsForm::PAGE, 'Firewall & NAT', 'System', 'Advanced',
				ApiPermission::AdvancedFirewall, null, '/assets/system/firewall-options.js',
				PfOptionsForm::class, PfOptionsPage::class, tabGroup: 'system-advanced'),
			new PageDefinition('system-advanced-tunables', SystemTunableForm::PAGE, 'System Tunables', 'System', 'Advanced',
				ApiPermission::SystemTunables, null, '/assets/system/tunables.js',
				SystemTunableForm::class, SystemTunablesPage::class, tabGroup: 'system-advanced'),
			new PageDefinition('system-advanced-notifications', NotificationForm::PAGE, 'Notifications', 'System', 'Advanced',
				ApiPermission::AdvancedNotifications, null, '/assets/system/notifications.js',
				NotificationForm::class, NotificationPage::class, tabGroup: 'system-advanced'),
			new PageDefinition('system-advanced-misc', MiscSettingsForm::PAGE, 'Miscellaneous', 'System', 'Advanced',
				ApiPermission::AdvancedMisc, null, '/assets/system/misc.js',
				MiscSettingsForm::class, MiscSettingsPage::class, tabGroup: 'system-advanced'),
			new PageDefinition('system-boot-environments', BootEnvironmentForm::PAGE, 'Boot Environments', 'System', null,
				ApiPermission::BootEnvironments, null, '/assets/system/boot-environments.js',
				BootEnvironmentForm::class, BootEnvironmentPage::class, tabGroup: 'system-bootenv'),
			new PageDefinition('system-boot-environment-settings', BootEnvironmentSettingsForm::PAGE, 'Settings', 'System', 'Boot Environments',
				ApiPermission::BootEnvironments, null, '/assets/system/boot-environment-settings.js',
				BootEnvironmentSettingsForm::class, BootEnvironmentSettingsPage::class, tabGroup: 'system-bootenv'),
			new PageDefinition('system-usermanager-settings', AuthSettingsForm::PAGE, 'Settings', 'System', 'User Manager',
				ApiPermission::UserManagerSettings, null, '/assets/system/auth-settings.js',
				AuthSettingsForm::class, AuthSettingsPage::class, tabGroup: 'system-usermanager'),
			new PageDefinition('system-two-factor', '/system/user-manager/two-factor', 'Two-Factor', 'System', 'User Manager',
				ApiPermission::UserManager, null, '/assets/system/two-factor.js', null, TwoFactorPage::class, tabGroup: 'system-usermanager'),
			new PageDefinition('system-authservers', AuthServerForm::PAGE, 'Authentication Servers', 'System', 'User Manager',
				ApiPermission::AuthServers, null, '/assets/system/auth-servers.js',
				AuthServerForm::class, AuthServerPage::class, tabGroup: 'system-usermanager'),
			new PageDefinition('system-update', SystemUpdateForm::PAGE, 'System Update', 'System', 'Update',
				ApiPermission::SystemUpdate, null, '/assets/system/system-update.js',
				SystemUpdateForm::class, SystemUpdatePage::class, queryFields: SystemUpdatePage::QUERY, tabGroup: 'system-update'),
			new PageDefinition('system-update-settings', UpdateSettingsForm::PAGE, 'Update Settings', 'System', 'Update',
				ApiPermission::UpdateSettings, null, '/assets/system/update-settings.js',
				UpdateSettingsForm::class, UpdateSettingsPage::class, tabGroup: 'system-update'),
			new PageDefinition('system-advanced-admin', AdminAccessForm::PAGE, 'Admin Access', 'System', 'Advanced',
				ApiPermission::AdminAccess, null, '/assets/system/admin-access.js',
				AdminAccessForm::class, AdminAccessPage::class, tabGroup: 'system-advanced'),
			new PageDefinition('system-high-availability', HaSyncForm::PAGE, 'High Availability Sync', 'System', null,
				ApiPermission::HaSync, null, '/assets/system/high-availability.js',
				HaSyncForm::class, HaSyncPage::class, tabGroup: 'system-high-availability'),
			new PageDefinition('system-restapi-settings', RestApiSettingsForm::PAGE, 'Settings', 'System', 'REST API',
				ApiPermission::RestApiSettings, null, '/assets/system/rest-api-settings.js',
				RestApiSettingsForm::class, RestApiSettingsPage::class, tabGroup: 'system-restapi'),
			new PageDefinition('system-restapi-listeners', '/system/rest-api/listeners', 'Listeners', 'System', 'REST API',
				ApiPermission::RestApiSettings, null, '/assets/system/rest-api-listeners.js',
				\FreeSense\Http\System\RestApiListenerForm::class, RestApiListenersPage::class, tabGroup: 'system-restapi'),
			new PageDefinition('system-restapi-guide', '/system/rest-api/guide', 'Guide', 'System', 'REST API',
				ApiPermission::RestApiExplorer, null, '/assets/system/rest-api-guide.js', tabGroup: 'system-restapi'),
			new PageDefinition('system-restapi-explorer', '/system/rest-api/explorer', 'API Explorer', 'System', 'REST API',
				ApiPermission::RestApiExplorer, null, '/assets/system/rest-api-explorer.js',
				null, RestApiExplorerPage::class, tabGroup: 'system-restapi'),
		];
	}
}
