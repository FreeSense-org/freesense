<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use FreeSense\System\CommandOutput;

/**
 * The per-certificate check of a TLS server (the pinned openvpn.tls-verify.php): the chain may not be deeper than the
 * server's "Certificate Depth", and with "OCSP Check" the peer certificate's serial must be reported good by the OCSP
 * responder for the server's CA. OpenVPN has already verified the signature chain and the revocation list.
 */
final readonly class TlsVerification {
	public function __construct(private string $base = InstanceContext::BASE, private string $openssl = '/usr/bin/openssl') {}

	public function accept(OpenVpnEntry $entry, int $maxDepth, int $depth, string $serial): bool {
		if ($depth > $maxDepth || $depth < 0) {
			return false;
		}
		if ($entry->kind !== 'server' || $entry->value('ocspcheck') !== 'yes' || $entry->value('ocspurl') === '' || $serial === '') {
			return true;
		}
		if (preg_match('/\A[0-9]{1,80}\z/', $serial) !== 1 || preg_match('#\Ahttps?://[^\s]{1,2000}\z#', $entry->value('ocspurl')) !== 1) {
			return false;
		}
		$ca = $this->base . '/' . $entry->instance() . '/ca.pem';
		$answer = CommandOutput::read([$this->openssl, 'ocsp', '-issuer', $ca, '-CAfile', $ca, '-resp_text', '-no_nonce',
			'-url', $entry->value('ocspurl'), '-serial', $serial], 1048576);
		return self::good($answer->stdout);
	}

	/** The pinned verdict on the responder's text: any error or failure refuses, else "Cert Status: good" with a successful response. */
	public static function good(string $text): bool {
		return preg_match('/(error|fail)/', $text) !== 1 && str_contains($text, 'Cert Status: good')
			&& str_contains($text, 'OCSP Response Status: successful (0x0)');
	}
}
