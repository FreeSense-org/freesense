<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/**
 * The daily certificate expiry notice, ready for the Certificates capability to call from its cron entry. A certificate is
 * announced when it has fewer days left than the smaller of the configured threshold and a third of its lifetime minus a day
 * (as in the pinned release), so a short-lived certificate is not announced from the day it is issued.
 */
final readonly class CertificateExpiryNotifier {
	public function __construct(private Dispatcher $dispatcher) {}

	/**
	 * @param list<CertificateExpiry> $certificates
	 * @return list<array{name:string,days:int}> the certificates announced, with whole days left (negative once expired)
	 */
	public function run(CertificateExpirySettings $settings, array $certificates, int $now): array {
		$announced = [];
		foreach ($this->due($settings, $certificates, $now) as $due) {
			$days = $due['days'];
			$this->dispatcher->send($days < 0 ? Severity::Critical : Severity::Warning, $days < 0 ? 'Certificate expired' : 'Certificate expires soon',
				'The certificate "' . $due['name'] . '" ' . ($days < 0 ? 'expired ' . -$days . ' day(s) ago' : 'expires in ' . $days . ' day(s)')
				. ' (' . gmdate('Y-m-d', $due['notAfter']) . ' UTC).', 'certificates');
			$announced[] = ['name' => $due['name'], 'days' => $days];
		}
		return $announced;
	}

	/** @return list<array{name:string,days:int,notAfter:int}> */
	public function due(CertificateExpirySettings $settings, array $certificates, int $now): array {
		if (!$settings->enabled) {
			return [];
		}
		$due = [];
		foreach ($certificates as $certificate) {
			if ($certificate->revoked && $settings->ignoreRevoked) {
				continue;
			}
			$lifetime = ($certificate->notAfter - $certificate->notBefore) / 86400;
			$window = min($lifetime / 3 - 1, $settings->days);
			$left = $certificate->notAfter - $now;
			if ($left <= $window * 86400) {
				$due[] = ['name' => $certificate->name, 'days' => (int)floor($left / 86400), 'notAfter' => $certificate->notAfter];
			}
		}
		return $due;
	}
}
