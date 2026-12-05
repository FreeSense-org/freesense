<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\Firewall\AliasOverviewPage;
use FreeSense\Http\Firewall\VirtualIpForm;
use FreeSense\Http\Firewall\VirtualIpPage;
use FreeSense\Http\Firewall\ScheduleForm;
use FreeSense\Http\Firewall\SchedulePage;
use FreeSense\Http\Firewall\LimiterForm;
use FreeSense\Http\Firewall\ShaperForm;
use FreeSense\Http\Firewall\ShaperWizardForm;
use FreeSense\Http\Firewall\ShaperPage;

/* Core pages of the Firewall menu area. Add a page by appending one PageDefinition; CorePages concatenates the registries. */
final class FirewallPages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('virtual-ips', VirtualIpForm::PAGE, 'Virtual IPs', 'Firewall', null,
				ApiPermission::VirtualIps, ApiPermission::VirtualIpEditor, '/assets/firewall/virtual-ips.js',
				VirtualIpForm::class, VirtualIpPage::class, ['/edit', '/edit/{id}']),
			new PageDefinition('firewall-aliases-all', AliasOverviewPage::PAGE, 'All Aliases', 'Firewall', 'Aliases',
				ApiPermission::Aliases, null, '/assets/firewall/aliases-all.js', null, AliasOverviewPage::class, tabGroup: 'firewall-aliases'),
			new PageDefinition('firewall-schedules', ScheduleForm::PAGE, 'Schedules', 'Firewall', null,
				ApiPermission::Schedules, null, '/assets/firewall/schedules.js', ScheduleForm::class, SchedulePage::class,
				queryFields: ['q' => 'text:128']),
			new PageDefinition('firewall-shaper', ShaperForm::PAGE, 'Traffic Shaper', 'Firewall', null,
				ApiPermission::Shaper, null, '/assets/firewall/shaper.js', ShaperForm::class, ShaperPage::class,
				queryFields: ['if' => 'text:32', 'queue' => 'text:63'], tabGroup: 'firewall-shaper'),
			new PageDefinition('firewall-shaper-queues', ShaperForm::QUEUES_PAGE, 'By Queue', 'Firewall', 'Traffic Shaper',
				ApiPermission::ShaperQueues, null, '/assets/firewall/shaper-queues.js', null, ShaperPage::class,
				queryFields: ['queue' => 'text:63'], tabGroup: 'firewall-shaper'),
			new PageDefinition('firewall-limiters', LimiterForm::PAGE, 'Limiters', 'Firewall', 'Traffic Shaper',
				ApiPermission::Limiters, null, '/assets/firewall/limiters.js', LimiterForm::class, ShaperPage::class,
				queryFields: ['q' => 'text:128', 'limiter' => 'text:32'], tabGroup: 'firewall-shaper'),
			new PageDefinition('firewall-shaper-wizards', ShaperWizardForm::PAGE, 'Wizards', 'Firewall', 'Traffic Shaper',
				ApiPermission::ShaperWizard, null, '/assets/firewall/shaper-wizards.js', ShaperWizardForm::class, ShaperPage::class,
				queryFields: ['wizard' => 'enum:multi|dedicated'], tabGroup: 'firewall-shaper'),
		];
	}
}
