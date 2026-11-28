<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Interfaces\InterfaceAssignmentForm;
use FreeSense\Http\Interfaces\InterfaceAssignmentsPage;
use FreeSense\Http\Interfaces\InterfaceSettingsForm;
use FreeSense\Http\Interfaces\InterfaceSettingsPage;
use FreeSense\Http\PageDefinition;

/* Core pages of the Interfaces menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class InterfacesPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('interface-assignments', InterfaceAssignmentForm::PAGE, 'Interface Assignments', 'Interfaces', null,
				ApiPermission::Assignments, null, '/assets/interfaces/assignments.js',
				InterfaceAssignmentForm::class, InterfaceAssignmentsPage::class, tabGroup: 'interfaces'),
			// `/interfaces` and `/interfaces/wan` belong to Status > Interfaces and the WAN page, so the per-interface page lives at
			// /interfaces/settings. Without a query it is the overview; `?if=<role>` (wan, lan, optN) opens one interface like the old
			// interfaces.php?if=<id>. A query keeps the page on the read grant for everyone who may see the overview.
			new PageDefinition('interface-settings', InterfaceSettingsForm::PAGE, 'Interfaces', 'Interfaces', 'Assignments',
				ApiPermission::WanSettings, null, '/assets/interfaces/interface.js',
				InterfaceSettingsForm::class, InterfaceSettingsPage::class, [], PageDefinition::DEFAULT_ID_PATTERN, ['if' => 'text:32']),
		];
	}
}
