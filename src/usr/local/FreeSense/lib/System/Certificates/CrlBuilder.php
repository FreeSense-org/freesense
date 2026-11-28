<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/**
 * Certificate revocation lists made and read by the openssl program (`openssl ca -gencrl`, `openssl crl`); the PHP extension has no
 * CRL support. The authority key lives for the duration of one call in a private directory that is removed afterwards.
 */
final readonly class CrlBuilder {
	/** The pinned reason list. -1 means no reason extension. */
	public const array REASONS = [-1 => 'No Status (default)', 0 => 'Unspecified', 1 => 'Key Compromise', 2 => 'CA Compromise', 3 => 'Affiliation Changed',
		4 => 'Superseded', 5 => 'Cessation of Operation', 6 => 'Certificate Hold', 9 => 'Privilege Withdrawn'];
	private const array REASON_NAMES = [0 => 'unspecified', 1 => 'keyCompromise', 2 => 'CACompromise', 3 => 'affiliationChanged', 4 => 'superseded',
		5 => 'cessationOfOperation', 6 => 'certificateHold', 9 => 'privilegeWithdrawn'];

	public function __construct(private string $openssl = '/usr/bin/openssl') {}

	/**
	 * @param list<array{serial:string,time:int,reason:int,subject:string}> $revoked serial as hexadecimal digits
	 * @return string the CRL in PEM
	 */
	public function build(string $caCertificate, string $caKey, array $revoked, int $days, int $number, string $digest): string {
		if ($days < 1 || $days > 3650 || $number < 1 || !in_array($digest, KeySpec::DIGESTS, true)) {
			throw new InvalidArgumentException('Enter a CRL lifetime of 1 to 3650 days and a positive serial.');
		}
		return $this->inDirectory(function (string $dir) use ($caCertificate, $caKey, $revoked, $days, $number, $digest): string {
			$expiry = gmdate('ymdHis', time() + 86400 * 365) . 'Z';
			$index = '';
			foreach ($revoked as $entry) {
				if (preg_match('/\A[0-9A-Fa-f]{1,40}\z/', $entry['serial']) !== 1 || (!isset(self::REASON_NAMES[$entry['reason']]) && $entry['reason'] !== -1)) {
					throw new InvalidArgumentException('A revoked entry has an invalid serial number or reason.');
				}
				$serial = strtoupper($entry['serial']);
				$serial = strlen($serial) % 2 === 1 ? '0' . $serial : $serial;
				$reason = $entry['reason'] === -1 ? '' : ',' . self::REASON_NAMES[$entry['reason']];
				$index .= "R\t$expiry\t" . gmdate('ymdHis', $entry['time']) . 'Z' . $reason . "\t$serial\tunknown\t/CN=revoked\n";
			}
			$digits = strtoupper(dechex($number));
			$files = ['index.txt' => $index, 'index.txt.attr' => "unique_subject = no\n", 'crlnumber' => (strlen($digits) % 2 === 1 ? '0' : '') . $digits . "\n",
				'ca.pem' => $caCertificate, 'ca.key' => $caKey];
			foreach ($files as $name => $content) {
				$this->write("$dir/$name", $content);
			}
			$this->write("$dir/ca.cnf", "[ca]\ndefault_ca = CA\n[CA]\ndatabase = $dir/index.txt\ncrlnumber = $dir/crlnumber\ncertificate = $dir/ca.pem\nprivate_key = $dir/ca.key\n"
				. "default_md = $digest\ndefault_crl_days = $days\ncrl_extensions = crl_ext\nunique_subject = no\n[crl_ext]\nauthorityKeyIdentifier = keyid\n");
			$result = CommandOutput::read([$this->openssl, 'ca', '-gencrl', '-config', "$dir/ca.cnf", '-crldays', (string)$days, '-md', $digest, '-out', "$dir/out.pem"], 4096);
			$pem = is_file("$dir/out.pem") ? (string)file_get_contents("$dir/out.pem") : '';
			if ($result->exitCode !== 0 || !str_contains($pem, 'BEGIN X509 CRL')) {
				throw new RuntimeException('OpenSSL could not create the revocation list. Check that the authority has a usable private key.');
			}
			return $pem;
		});
	}

	/**
	 * Validate a pasted CRL, optionally against its authority's certificate, and describe it.
	 * @return array{issuer:string,lastUpdate:string,nextUpdate:string,revoked:int,verified:bool}
	 */
	public function inspect(string $crl, ?string $caCertificate): array {
		if (!str_contains($crl, '-----BEGIN X509 CRL-----') || strlen($crl) > 8388608) {
			throw new InvalidArgumentException('Enter a certificate revocation list in X.509 CRL (PEM) format.');
		}
		return $this->inDirectory(function (string $dir) use ($crl, $caCertificate): array {
			$this->write("$dir/crl.pem", $crl);
			$text = CommandOutput::read([$this->openssl, 'crl', '-in', "$dir/crl.pem", '-noout', '-issuer', '-lastupdate', '-nextupdate'], 65536);
			if ($text->exitCode !== 0) {
				throw new InvalidArgumentException('The revocation list cannot be read.');
			}
			$field = static fn(string $name): string => preg_match('/^' . $name . '=(.*)$/m', $text->stdout, $m) === 1 ? trim($m[1]) : '';
			$full = CommandOutput::read([$this->openssl, 'crl', '-in', "$dir/crl.pem", '-noout', '-text'], 8388608);
			$verified = false;
			if ($caCertificate !== null) {
				$this->write("$dir/ca.pem", $caCertificate);
				$verified = CommandOutput::read([$this->openssl, 'crl', '-in', "$dir/crl.pem", '-noout', '-CAfile', "$dir/ca.pem", '-verify'], 4096)->exitCode === 0;
			}
			return ['issuer' => $field('issuer'), 'lastUpdate' => $field('lastUpdate'), 'nextUpdate' => $field('nextUpdate'),
				'revoked' => preg_match_all('/^\s+Serial Number:/m', $full->stdout) ?: 0, 'verified' => $verified];
		});
	}

	/** @template T @param callable(string):T $operation @return T */
	private function inDirectory(callable $operation): mixed {
		$dir = sys_get_temp_dir() . '/fs-crl-' . bin2hex(random_bytes(8));
		if (!mkdir($dir, 0700)) {
			throw new RuntimeException('Could not stage the revocation list.');
		}
		try {
			return $operation($dir);
		} finally {
			foreach (glob($dir . '/*') ?: [] as $file) {
				@unlink($file);
			}
			@rmdir($dir);
		}
	}

	private function write(string $path, string $content): void {
		if (file_put_contents($path, $content) === false || !chmod($path, 0600)) {
			throw new RuntimeException('Could not stage the revocation list.');
		}
	}
}
