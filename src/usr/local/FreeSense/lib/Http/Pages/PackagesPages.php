<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Packages\PackageAvailablePage;
use FreeSense\Http\Packages\PackageInstalledPage;
use FreeSense\Http\Packages\PackageInstallForm;
use FreeSense\Http\Packages\PackageInstallPage;
use FreeSense\Http\Packages\PackageRepositoriesPage;
use FreeSense\Http\Packages\PackageRepositoryForm;
use FreeSense\Http\PageDefinition;

/* System > Package Manager: installed packages, the available catalogue, repositories and the install job. The tab strip is `system-packages`. */
final class PackagesPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('system-packages-installed', PackageInstalledPage::PAGE, 'Installed Packages', 'System', 'Package Manager',
				ApiPermission::PackagesInstalled, null, '/assets/system/packages-installed.js', null, PackageInstalledPage::class,
				queryFields: PackageInstalledPage::QUERY, tabGroup: 'system-packages'),
			new PageDefinition('system-packages-available', PackageAvailablePage::PAGE, 'Available Packages', 'System', 'Package Manager',
				ApiPermission::PackagesAvailable, null, '/assets/system/packages-available.js', null, PackageAvailablePage::class,
				queryFields: PackageAvailablePage::QUERY, tabGroup: 'system-packages'),
			new PageDefinition('system-packages-repositories', PackageRepositoryForm::PAGE, 'Repositories', 'System', 'Package Manager',
				ApiPermission::PackageRepositories, null, '/assets/system/packages-repositories.js', PackageRepositoryForm::class, PackageRepositoriesPage::class,
				tabGroup: 'system-packages'),
			new PageDefinition('system-packages-install', PackageInstallForm::PAGE, 'Install', 'System', 'Package Manager',
				ApiPermission::PackageInstall, null, '/assets/system/packages-install.js', PackageInstallForm::class, PackageInstallPage::class,
				queryFields: PackageInstallPage::QUERY, tabGroup: 'system-packages'),
		];
	}
}
