<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;
use Throwable;

/**
 * The daily job behind the "renew automatically" switch of a certificate: an entry with the switch on is reissued with the same
 * key, subject and names once a third of its lifetime is left, and the services that present it are told afterwards. One entry
 * that cannot be renewed (no private key, issuer not held here) is reported and never blocks the others.
 */
final readonly class AutoRenewal {
	public function __construct(private Renewal $renewal, private Certificates $certificates) {}

	/**
	 * Entries whose remaining lifetime is at most a third of the whole. Revoked and key-less entries are left out.
	 * @return list<array{refid:string,descr:string}>
	 */
	public function due(DOMDocument $document, int $now): array {
		$due = [];
		foreach ($this->certificates->rows($document, $now) as $row) {
			if (!$row['autorenew'] || $row['revoked'] || !$row['hasKey'] || $row['validFrom'] === null || $row['validUntil'] === null) {
				continue;
			}
			$lifetime = $row['validUntil'] - $row['validFrom'];
			if ($lifetime > 0 && $row['validUntil'] - $now <= intdiv($lifetime, 3)) {
				$due[] = ['refid' => (string)$row['refid'], 'descr' => (string)$row['descr']];
			}
		}
		return $due;
	}

	/**
	 * Renew every due entry in the document; the caller commits the document and then runs {@see self::commands()}.
	 * @return array{renewed:list<array{refid:string,descr:string,uses:list<string>}>,failed:list<array{refid:string,descr:string,reason:string}>}
	 */
	public function run(DOMDocument $document, int $now): array {
		$usage = new CertificateUsage($document);
		$renewed = [];
		$failed = [];
		foreach ($this->due($document, $now) as $entry) {
			try {
				$this->renewal->renew($document, 'cert', $entry['refid'], true, false, false, $now);
				$renewed[] = $entry + ['uses' => $usage->of($entry['refid'], false)];
			} catch (Throwable $failure) {
				$failed[] = $entry + ['reason' => $failure instanceof \DomainException || $failure instanceof \FreeSense\Validation\InvalidField ? $failure->getMessage() : 'The certificate could not be renewed.'];
			}
		}
		return ['renewed' => $renewed, 'failed' => $failed];
	}

	/**
	 * The commands that make the services present the renewed certificates, each once, for the uses {@see CertificateUsage::of()}
	 * names. The REST API listeners compare the certificate they serve with the saved one, so they always get a pass.
	 * @param list<list<string>> $uses the `uses` of every renewed entry
	 * @return list<list<string>>
	 */
	public static function commands(array $uses): array {
		$commands = [];
		foreach (array_merge(...($uses === [] ? [[]] : $uses)) as $use) {
			if ($use === 'Web server') {
				$commands['web'] = ['/usr/local/sbin/freesense-management-service', 'restart'];
			} elseif (str_starts_with($use, 'OpenVPN ')) {
				$commands['openvpn'] = ['/usr/local/sbin/freesense-openvpn', 'apply', 'force'];
			} elseif (str_starts_with($use, 'IPsec: ')) {
				$commands['ipsec'] = ['/usr/local/sbin/freesense-ipsec', 'apply'];
			}
		}
		if ($uses !== []) {
			$commands['rest'] = ['/usr/local/sbin/freesense-rest-api', 'listeners'];
		}
		return array_values($commands);
	}
}
