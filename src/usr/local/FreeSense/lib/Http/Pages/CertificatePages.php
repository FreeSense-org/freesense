<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Pages;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\Certificates\AuthorityForm;
use FreeSense\Http\Certificates\AuthorityPage;
use FreeSense\Http\Certificates\CertificateForm;
use FreeSense\Http\Certificates\CertificatePage;
use FreeSense\Http\Certificates\CrlForm;
use FreeSense\Http\Certificates\CrlPage;
use FreeSense\Http\PageDefinition;
use FreeSense\Http\Certificates\RenewForm;
use FreeSense\Http\Certificates\RenewPage;

/* System > Certificates: authorities, certificates, revocation lists and renewal. Their tab strip is the `system-certificates` tab group. */
final class CertificatePages {
	/** @return list<PageDefinition> */
	public static function definitions(): array {
		return [
			new PageDefinition('system-certificate-authorities', AuthorityForm::PAGE, 'Authorities', 'System', 'Certificates',
				ApiPermission::CertificateAuthorities, null, '/assets/system/certificate-authorities.js',
				AuthorityForm::class, AuthorityPage::class, tabGroup: 'system-certificates'),
			new PageDefinition('system-certificate-list', CertificateForm::PAGE, 'Certificates', 'System', 'Certificates',
				ApiPermission::Certificates, null, '/assets/system/certificates.js',
				CertificateForm::class, CertificatePage::class, tabGroup: 'system-certificates'),
			new PageDefinition('system-certificate-revocation', CrlForm::PAGE, 'Revocation', 'System', 'Certificates',
				ApiPermission::Revocation, null, '/assets/system/certificate-revocation.js',
				CrlForm::class, CrlPage::class, tabGroup: 'system-certificates'),
			new PageDefinition('system-certificate-renew', RenewForm::PAGE, 'Renew', 'System', 'Certificates',
				ApiPermission::CertificateRenewal, ApiPermission::CertificateRenewalReview, '/assets/system/certificate-renew.js',
				RenewForm::class, RenewPage::class, ['/ca/{id}', '/cert/{id}'], '[a-f0-9]{13}', tabGroup: 'system-certificates'),
		];
	}
}
