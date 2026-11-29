<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\CaptivePortal\ConfigurationForm;
use FreeSense\Http\CaptivePortal\ConfigurationPage;
use FreeSense\Http\CaptivePortal\FilesForm;
use FreeSense\Http\CaptivePortal\FilesPage;
use FreeSense\Http\CaptivePortal\HaForm;
use FreeSense\Http\CaptivePortal\HaPage;
use FreeSense\Http\CaptivePortal\AllowedHostnameForm;
use FreeSense\Http\CaptivePortal\AllowedIpForm;
use FreeSense\Http\CaptivePortal\MacForm;
use FreeSense\Http\CaptivePortal\RecordsPage;
use FreeSense\Http\CaptivePortal\StatusForm;
use FreeSense\Http\CaptivePortal\VoucherExpireForm;
use FreeSense\Http\CaptivePortal\VoucherTestForm;
use FreeSense\Http\CaptivePortal\StatusPage;
use FreeSense\Http\CaptivePortal\VoucherForm;
use FreeSense\Http\CaptivePortal\VouchersPage;
use FreeSense\Http\CaptivePortal\ZonesForm;
use FreeSense\Http\CaptivePortal\ZonesPage;
use FreeSense\Http\PageDefinition;

/* Services > Captive Portal (zones and the tabs of one zone) and Status > Captive Portal. */
final class CaptivePortalPages {
	private const array ZONE = ['zone' => 'text:32'];

	/** @return list<PageDefinition> */
	public static function definitions(): array {
		$tab = static fn(string $id, string $path, string $title, ApiPermission $read, ?ApiPermission $editor, string $module, ?string $forms,
			string $reader, array $sub = [], string $pattern = PageDefinition::DEFAULT_ID_PATTERN): PageDefinition => new PageDefinition($id, $path, $title,
			'Services', 'Captive Portal', $read, $editor, "/assets/services/$module.js", $forms, $reader, $sub, $pattern, self::ZONE, 'services-captiveportal');
		$status = static fn(string $id, string $path, string $title, ApiPermission $read, ?ApiPermission $editor, string $module, ?string $forms): PageDefinition
			=> new PageDefinition($id, StatusForm::PAGE . $path, $title, 'Status', 'Captive Portal', $read, $editor, "/assets/status/$module.js", $forms,
			StatusPage::class, [], PageDefinition::DEFAULT_ID_PATTERN, self::ZONE, 'status-captiveportal');
		return [
			new PageDefinition('services-captive-portal', ZonesForm::PAGE, 'Captive Portal', 'Services', null, ApiPermission::CaptivePortalZones,
				ApiPermission::CaptivePortalZoneEditor, '/assets/services/captive-portal.js', ZonesForm::class, ZonesPage::class),
			$tab('services-captive-portal-configuration', ConfigurationForm::PAGE, 'Configuration', ApiPermission::CaptivePortal, ApiPermission::CaptivePortal,
				'captive-portal-configuration', ConfigurationForm::class, ConfigurationPage::class, ['/page/{id}'], '(?:html|err|logout)'),
			$tab('services-captive-portal-macs', MacForm::PAGE, 'MACs', ApiPermission::CaptivePortalMacs, null,
				'captive-portal-macs', MacForm::class, RecordsPage::class),
			$tab('services-captive-portal-allowed-ips', AllowedIpForm::PAGE, 'Allowed IP Addresses', ApiPermission::CaptivePortalAllowedIps, null,
				'captive-portal-allowed-ips', AllowedIpForm::class, RecordsPage::class),
			$tab('services-captive-portal-allowed-hostnames', AllowedHostnameForm::PAGE, 'Allowed Hostnames',
				ApiPermission::CaptivePortalAllowedHostnames, null, 'captive-portal-allowed-hostnames', AllowedHostnameForm::class, RecordsPage::class),
			$tab('services-captive-portal-vouchers', VoucherForm::PAGE, 'Vouchers', ApiPermission::CaptivePortalVouchers, ApiPermission::CaptivePortalVouchers,
				'captive-portal-vouchers', VoucherForm::class, VouchersPage::class, ['/export/{id}'], '[0-9]{1,4}'),
			$tab('services-captive-portal-high-availability', HaForm::PAGE, 'High Availability', ApiPermission::CaptivePortalHa, null,
				'captive-portal-high-availability', HaForm::class, HaPage::class),
			$tab('services-captive-portal-files', FilesForm::PAGE, 'File Manager', ApiPermission::CaptivePortalFiles, null,
				'captive-portal-files', FilesForm::class, FilesPage::class),
			$status('status-captive-portal', '', 'Active Users', ApiPermission::CaptivePortalStatus, null, 'captive-portal', StatusForm::class),
			$status('status-captive-portal-vouchers', '/vouchers', 'Active Vouchers', ApiPermission::CaptivePortalVoucherStatus, null,
				'captive-portal-vouchers', null),
			$status('status-captive-portal-voucher-rolls', '/voucher-rolls', 'Voucher Rolls', ApiPermission::CaptivePortalRollStatus, null,
				'captive-portal-voucher-rolls', null),
			$status('status-captive-portal-test', '/test', 'Test Vouchers', ApiPermission::CaptivePortalVoucherTest, null, 'captive-portal-test', VoucherTestForm::class),
			$status('status-captive-portal-expire', '/expire', 'Expire Vouchers', ApiPermission::CaptivePortalVoucherExpiry, null,
				'captive-portal-expire', VoucherExpireForm::class),
		];
	}
}
