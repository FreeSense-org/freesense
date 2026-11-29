<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Http\Pages\CertificatePages;
use FreeSense\Http\Pages\DiagnosticsPages;
use FreeSense\Http\Pages\FirewallPages;
use FreeSense\Http\Pages\InterfacesPages;
use FreeSense\Http\Pages\IpsecPages;
use FreeSense\Http\Pages\CaptivePortalPages;
use FreeSense\Http\Pages\PackagesPages;
use FreeSense\Http\Pages\OpenVpnPages;
use FreeSense\Http\Pages\PppPages;
use FreeSense\Http\Pages\ServicesPages;
use FreeSense\Http\Pages\StatusPages;
use FreeSense\Http\Pages\SystemPages;

/* Data only: the per-area registries in lib/Http/Pages/ hold the page definitions; add a page to exactly one of them. */
final class CorePages {
	/** The registries, in menu order. */
	public const array REGISTRIES = [SystemPages::class, CertificatePages::class, FirewallPages::class, InterfacesPages::class, ServicesPages::class,
		StatusPages::class, DiagnosticsPages::class, PackagesPages::class, PppPages::class, OpenVpnPages::class, IpsecPages::class, CaptivePortalPages::class];

	/** @return list<PageDefinition> */
	public static function definitions(): array {
		$pages = [];
		foreach (self::REGISTRIES as $registry) {
			array_push($pages, ...$registry::definitions());
		}
		return $pages;
	}
}
