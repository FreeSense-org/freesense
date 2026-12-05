<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Firewall\CarpStatusForm;
use FreeSense\Http\Firewall\CarpStatusPage;
use FreeSense\Http\Interfaces\InterfaceAssignmentForm;
use FreeSense\Http\Interfaces\InterfaceAssignmentsPage;
use FreeSense\Http\Interfaces\InterfaceSettingsForm;
use FreeSense\Http\Interfaces\InterfaceSettingsPage;
use FreeSense\Http\Interfaces\LaggForm;
use FreeSense\Http\Interfaces\LaggPage;
use FreeSense\Http\Interfaces\BridgeForm;
use FreeSense\Http\Interfaces\BridgePage;
use FreeSense\Http\Interfaces\GifForm;
use FreeSense\Http\Interfaces\GifPage;
use FreeSense\Http\Interfaces\GreForm;
use FreeSense\Http\Interfaces\GrePage;
use FreeSense\Http\Interfaces\VxlanForm;
use FreeSense\Http\Interfaces\VxlanPage;
use FreeSense\Http\Interfaces\QinqForm;
use FreeSense\Http\Interfaces\QinqPage;
use FreeSense\Http\Interfaces\VlanForm;
use FreeSense\Http\Interfaces\VlanPage;
use FreeSense\Http\Interfaces\WirelessForm;
use FreeSense\Http\Interfaces\WirelessPage;
use FreeSense\Http\Interfaces\WirelessStatusForm;
use FreeSense\Http\Interfaces\WirelessStatusPage;
use FreeSense\Http\PageDefinition;

/* Core pages of the Interfaces menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class InterfacesPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		$device = static fn(string $id, string $title, ApiPermission $read, ApiPermission $editor, string $forms, string $reader): PageDefinition
			=> new PageDefinition("interfaces-$id", $forms::PAGE, $title, 'Interfaces', 'Assignments', $read, $editor, "/assets/interfaces/$id.js",
				$forms, $reader, ['/edit', '/edit/{id}'], '(?:0|[1-9][0-9]{0,3})', ['q' => 'text:64'], tabGroup: 'interfaces');
		return [
			$device('laggs', 'LAGGs', ApiPermission::Laggs, ApiPermission::LaggEditor, LaggForm::class, LaggPage::class),
			$device('bridges', 'Bridges', ApiPermission::Bridges, ApiPermission::BridgeEditor, BridgeForm::class, BridgePage::class),
			$device('gifs', 'GIFs', ApiPermission::Gifs, ApiPermission::GifEditor, GifForm::class, GifPage::class),
			$device('gres', 'GREs', ApiPermission::Gres, ApiPermission::GreEditor, GreForm::class, GrePage::class),
			$device('vxlans', 'VXLANs', ApiPermission::Vxlans, ApiPermission::VxlanEditor, VxlanForm::class, VxlanPage::class),
			// Status > CARP belongs to the virtual IPs and cluster capability registered here.
			new PageDefinition('status-carp', CarpStatusForm::PAGE, 'CARP', 'Status', null, ApiPermission::CarpStatus, null,
				'/assets/status/carp.js', CarpStatusForm::class, CarpStatusPage::class),
			$device('vlans', 'VLANs', ApiPermission::Vlans, ApiPermission::VlanEditor, VlanForm::class, VlanPage::class),
			$device('qinqs', 'QinQs', ApiPermission::Qinqs, ApiPermission::QinqEditor, QinqForm::class, QinqPage::class),
			$device('wireless', 'Wireless', ApiPermission::Wireless, ApiPermission::WirelessEditor, WirelessForm::class, WirelessPage::class),
			// Status > Wireless: `?if=<role>` shows one interface, no query every wireless interface.
			new PageDefinition('status-wireless', WirelessStatusForm::PAGE, 'Wireless', 'Status', null, ApiPermission::WirelessStatus, null,
				'/assets/status/wireless.js', WirelessStatusForm::class, WirelessStatusPage::class, [], PageDefinition::DEFAULT_ID_PATTERN, ['if' => 'text:32'],
				tabGroup: 'status-wireless-interfaces'),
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
