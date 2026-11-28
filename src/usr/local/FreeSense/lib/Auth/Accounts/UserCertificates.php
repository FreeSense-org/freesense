<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use DOMDocument;
use FreeSense\System\Certificates\Authorities;
use FreeSense\System\Certificates\Certificates;
use FreeSense\System\Certificates\KeySpec;
use FreeSense\System\Certificates\OpenSslOperations;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\Validation\InvalidField;

/**
 * The certificates of a user in the User Manager: issue a user certificate from an internal authority (the Certificates
 * package class does the signing, the common name is the user name and the subject follows the authority, as the pinned page
 * did), list the associated certificates and drop an association. Removing an association never deletes the certificate.
 * Callers hold the configuration transaction.
 */
final readonly class UserCertificates {
	public const int DEFAULT_DAYS = 3650;

	public function __construct(private Certificates $certificates) {}

	public static function standard(): self {
		$ssl = new OpenSslOperations();
		return new self(new Certificates($ssl, new Authorities($ssl)));
	}

	/**
	 * The internal authorities that can sign (they have a private key).
	 * @return list<array{refid:string,descr:string}>
	 */
	public function authorities(DOMDocument $document): array {
		$list = [];
		foreach ((new PkiSection($document, 'ca'))->all() as $ca) {
			if (PkiSection::pem($ca, 'prv') !== '') {
				$list[] = ['refid' => (string)$ca['refid'], 'descr' => (string)($ca['descr'] ?? '')];
			}
		}
		usort($list, static fn(array $a, array $b): int => strcasecmp($a['descr'], $b['descr']));
		return $list;
	}

	/**
	 * @param list<string> $refids the associations of the user
	 * @return list<array{refid:string,descr:string,ca:string,revoked:bool,expired:bool,validUntil:?int}>
	 */
	public function rows(DOMDocument $document, array $refids, int $now): array {
		$byRefid = [];
		foreach ($this->certificates->rows($document, $now) as $row) {
			$byRefid[$row['refid']] = $row;
		}
		$rows = [];
		foreach ($refids as $refid) {
			$row = $byRefid[$refid] ?? null;
			$rows[] = ['refid' => $refid, 'descr' => $row['descr'] ?? $refid, 'ca' => $row === null ? '' : (string)$row['issuer'],
				'revoked' => $row['revoked'] ?? false, 'expired' => $row['expired'] ?? false, 'validUntil' => $row['validUntil'] ?? null];
		}
		return $rows;
	}

	/**
	 * Issues the certificate and returns its reference. Field errors name the form fields `certName`, `certCaref`, `certKeytype`,
	 * `certKeylen`, `certEcname`, `certDigest` and `certLifetime`.
	 * @param array{name:string,caref:string,keytype:string,keylen:int,ecname:string,digest:string,lifetime:int} $request
	 */
	public function issue(DOMDocument $document, string $username, array $request, int $now): string {
		$ca = (new PkiSection($document, 'ca'))->find($request['caref']);
		if ($ca === null || PkiSection::pem($ca, 'prv') === '') {
			throw new InvalidField('certCaref', 'Choose a certificate authority that has a private key.');
		}
		$values = ['method' => 'internal', 'descr' => $request['name'], 'caref' => $request['caref'], 'lifetime' => $request['lifetime'],
			'type' => 'user', 'keytype' => $request['keytype'], 'keylen' => $request['keylen'], 'ecname' => $request['ecname'],
			'digest_alg' => $request['digest'], 'dn_commonname' => $username] + $this->authoritySubject(PkiSection::pem($ca, 'crt'))
			+ ['altnames' => $this->altNames($username)];
		try {
			return $this->certificates->create($document, $values, $now);
		} catch (InvalidField $error) {
			$map = ['descr' => 'certName', 'caref' => 'certCaref', 'lifetime' => 'certLifetime', 'keytype' => 'certKeytype', 'keylen' => 'certKeylen',
				'ecname' => 'certEcname', 'digest_alg' => 'certDigest'];
			throw new InvalidField($map[$error->field] ?? 'certName', $error->getMessage());
		}
	}

	/** Country, state, locality, organisation and unit of the authority, carried into the user certificate. @return array<string,string> */
	private function authoritySubject(string $pem): array {
		$certificate = $pem === '' ? false : @openssl_x509_read($pem);
		$subject = $certificate === false ? [] : (openssl_x509_parse($certificate)['subject'] ?? []);
		$out = [];
		foreach (['dn_country' => 'C', 'dn_state' => 'ST', 'dn_city' => 'L', 'dn_organization' => 'O', 'dn_organizationalunit' => 'OU'] as $field => $short) {
			$value = $subject[$short] ?? '';
			$out[$field] = is_array($value) ? (string)($value[0] ?? '') : (string)$value;
		}
		return $out;
	}

	/**
	 * The user name as a subject alternative name when it is an address or a host name (as the pinned cert_add_altname_type did).
	 * @return list<array{type:string,value:string}>
	 */
	private function altNames(string $username): array {
		if (filter_var($username, FILTER_VALIDATE_IP) !== false) {
			return [['type' => 'IP', 'value' => $username]];
		}
		if (filter_var($username, FILTER_VALIDATE_EMAIL) !== false) {
			return [['type' => 'email', 'value' => $username]];
		}
		return preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\z/', $username) === 1
			? [['type' => 'DNS', 'value' => $username]] : [];
	}
}
