<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Firewall pages. */
final readonly class FirewallRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/firewall' => ManagementRoute::Shell,
			'/firewall/aliases' => ManagementRoute::Shell,
			'/firewall/aliases/ports' => ManagementRoute::Shell,
			'/firewall/aliases/urls' => ManagementRoute::Shell,
			'/firewall/nat/port-forwards' => ManagementRoute::Shell,
			'/firewall/nat/one-to-one' => ManagementRoute::Shell,
			'/firewall/nat/outbound' => ManagementRoute::Shell,
			'/firewall/nat/npt' => ManagementRoute::Shell,
			'/assets/firewall/npt.js' => ManagementRoute::NptScript,
			'/assets/firewall/nat-list.js' => ManagementRoute::NatListScript,
			'/assets/firewall/shaper-common.js' => ManagementRoute::ShaperCommonScript,
			NptForm::CATALOG => ManagementRoute::NptMappings,
			'/assets/firewall/aliases.js' => ManagementRoute::AliasScript,
			'/assets/firewall/url-aliases.js' => ManagementRoute::UrlAliasScript,
			'/assets/firewall/rules.js' => ManagementRoute::FirewallScript,
			'/assets/firewall/one-to-one.js' => ManagementRoute::OneToOneScript,
			'/assets/firewall/outbound.js' => ManagementRoute::OutboundMappingScript,
			'/assets/firewall/port-forwards.js' => ManagementRoute::PortForwardScript,
			'/api/v1/firewall/rules' => ManagementRoute::FirewallRules,
			'/api/v1/firewall/aliases' => ManagementRoute::FirewallAliases,
			'/api/v1/firewall/aliases/ports' => ManagementRoute::FirewallPortAliases,
			UrlAliasForm::CATALOG => ManagementRoute::FirewallUrlAliases,
			OneToOneForm::CATALOG => ManagementRoute::OneToOneMappings,
			OutboundMappingForm::CATALOG => ManagementRoute::OutboundMappings,
			PortForwardForm::CATALOG => ManagementRoute::PortForwards,
			'/api/v1/firewall/nat/outbound-mode' => ManagementRoute::OutboundNat,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::AliasScript, 'www/assets/firewall/aliases.js', 'text/javascript'],
			[ManagementRoute::UrlAliasScript, 'www/assets/firewall/url-aliases.js', 'text/javascript'],
			[ManagementRoute::FirewallScript, 'www/assets/firewall/rules.js', 'text/javascript'],
			[ManagementRoute::OneToOneScript, 'www/assets/firewall/one-to-one.js', 'text/javascript'],
			[ManagementRoute::NptScript, 'www/assets/firewall/npt.js', 'text/javascript'],
			[ManagementRoute::NatListScript, 'www/assets/firewall/nat-list.js', 'text/javascript'],
			[ManagementRoute::ShaperCommonScript, 'www/assets/firewall/shaper-common.js', 'text/javascript'],
			[ManagementRoute::OutboundMappingScript, 'www/assets/firewall/outbound.js', 'text/javascript'],
			[ManagementRoute::PortForwardScript, 'www/assets/firewall/port-forwards.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::FirewallRules, ManagementRoute::FirewallRules],
			[ApiPermission::Aliases, ManagementRoute::FirewallAliases, ManagementRoute::FirewallPortAliases,
				ManagementRoute::FirewallUrlAliases],
			[ApiPermission::PortForwards, ManagementRoute::PortForwards],
			[ApiPermission::OneToOne, ManagementRoute::OneToOneMappings],
			[ApiPermission::Npt, ManagementRoute::NptMappings],
			[ApiPermission::OutboundNat, ManagementRoute::OutboundMappings, ManagementRoute::OutboundNat],
			[null, ManagementRoute::FirewallScript, ManagementRoute::AliasScript, ManagementRoute::UrlAliasScript,
				ManagementRoute::PortForwardScript, ManagementRoute::OneToOneScript,
				ManagementRoute::OutboundMappingScript, ManagementRoute::NptScript, ManagementRoute::NatListScript, ManagementRoute::ShaperCommonScript],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [];
		foreach ([
			...FirewallForm::cases(),
			...FilterReloadForm::cases(),
			...AliasForm::cases(),
			...EasyRuleForm::cases(),
			...UrlAliasForm::cases(),
			...PortForwardForm::cases(),
			...OutboundMappingForm::cases(),
			...OneToOneForm::cases(),
			...NptForm::cases(),
			...ForwardSeparatorForm::cases(),
			...RuleSeparatorForm::cases(),
			...VirtualIpForm::cases(),
			...ScheduleForm::cases(),
			...ShaperForm::cases(),
			...LimiterForm::cases(),
			...ShaperWizardForm::cases(),
			...PfOptionsForm::cases(),
		] as $form) {
			$commands[$form->value] = $form;
		}
		$commands[RuleStatesForm::ID] = new RuleStatesForm();
		return $commands;
	}
}
