<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Dns pages. */
final readonly class DnsRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			'/services/dns' => ManagementRoute::Shell,
			'/api/v1/services/dns/forwarders' => ManagementRoute::DnsForwarders,
			DomainOverrideForm::PAGE => ManagementRoute::Shell,
			DomainOverrideForm::PAGE . '/edit' => ManagementRoute::Shell,
			AccessListForm::PAGE => ManagementRoute::Shell,
			AccessListForm::PAGE . '/edit' => ManagementRoute::Shell,
			AccessListForm::PATH => ManagementRoute::DnsAccessLists,
			AccessListForm::PATH . '/edit' => ManagementRoute::DnsAccessEditor,
			'/assets/services/dns-access.js' => ManagementRoute::DnsAccessScript,
			DomainOverrideForm::PATH => ManagementRoute::DnsDomains,
			DomainOverrideForm::PATH . '/edit' => ManagementRoute::DnsDomainEditor,
			'/assets/services/dns-domains.js' => ManagementRoute::DnsDomainsScript,
			ResolverOptionsForm::PAGE => ManagementRoute::Shell,
			ResolverOptionsForm::PATH => ManagementRoute::DnsAdvanced,
			'/assets/services/dns-resolver.js' => ManagementRoute::DnsResolverScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [
			'~\A/services/dns/access-lists/edit/[a-f0-9]{32}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/services/dns/access-lists/edit/[a-f0-9]{32}\z~' => ManagementRoute::DnsAccessEditor,
			'~\A/services/dns/domain-overrides/edit/[0-9a-f]{32}\z~' => ManagementRoute::Shell,
			'~\A/api/v1/services/dns/domain-overrides/edit/[0-9a-f]{32}\z~' => ManagementRoute::DnsDomainEditor,
			'~\A/api/v1/services/dns/host-overrides/[0-9a-f]{32}\z~' => ManagementRoute::DnsHost,
		];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::DnsResolverScript, 'www/assets/services/dns-resolver.js', 'text/javascript'],
			[ManagementRoute::DnsAccessScript, 'www/assets/services/dns-access.js', 'text/javascript'],
			[ManagementRoute::DnsDomainsScript, 'www/assets/services/dns-domains.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::Resolver, ManagementRoute::DnsForwarders, ManagementRoute::DnsDomains, ManagementRoute::DnsHost],
			[ApiPermission::DnsAdvanced, ManagementRoute::DnsAdvanced],
			[ApiPermission::DnsDomainEditor, ManagementRoute::DnsDomainEditor],
			[ApiPermission::DnsAccessLists, ManagementRoute::DnsAccessLists, ManagementRoute::DnsAccessEditor],
			[null, ManagementRoute::DnsAccessScript, ManagementRoute::DnsResolverScript, ManagementRoute::DnsDomainsScript],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [
			'saveResolverOptions' => new ResolverOptionsForm(),
			'saveResolverService' => new ResolverServiceForm(),
			ResolverCustomForm::OPERATION => new ResolverCustomForm(),
			'saveDnsForwarders' => new DnsForwarderForm(),
			ResolverApplyForm::OPERATION => new ResolverApplyForm(),
		];
		foreach ([...HostOverrideForm::cases(), ...DomainOverrideForm::cases(), ...AccessListForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		return $commands;
	}
}
