<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;
use DomainException;
use FreeSense\Notifications\CertificateExpiry;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Certificates (`cert` sections): import (PEM or PKCS#12), create internal, create a signing request, sign a request, complete a
 * request, edit, export and delete. Callers hold the configuration transaction and the privilege.
 */
final readonly class Certificates {
	public const array METHODS = ['import', 'internal', 'external', 'sign'];
	public const int MAX_DAYS = 3650;

	public function __construct(private OpenSslOperations $ssl, private Authorities $authorities) {}

	/** @return list<array<string,mixed>> list rows without key material */
	public function rows(DOMDocument $document, int $now): array {
		$usage = new CertificateUsage($document);
		$authorities = (new PkiSection($document, 'ca'))->all();
		$revoked = $this->revokedSerials($document);
		$rows = [];
		foreach ((new PkiSection($document, 'cert'))->all() as $record) {
			$pem = PkiSection::pem($record, 'crt');
			$info = $pem === '' ? null : $this->read($pem);
			$issuer = isset($record['caref']) ? $this->description($authorities, (string)$record['caref']) : null;
			$rows[] = ['refid' => $record['refid'], 'descr' => $record['descr'] ?? '', 'pending' => $info === null && PkiSection::pem($record, 'csr') !== '',
				'issuer' => $issuer ?? ($info === null ? '' : ($info->selfSigned ? 'self-signed' : 'external')), 'caref' => $record['caref'] ?? null,
				'subject' => $info?->subject ?? ($record['descr'] ?? ''), 'altNames' => $info?->altNames ?? [], 'serialNumber' => $info?->serialHex ?? '',
				'validFrom' => $info?->notBefore, 'validUntil' => $info?->notAfter, 'expired' => $info?->expired($now) ?? false,
				'purpose' => $info?->purpose ?? '', 'isCa' => $info?->isCa ?? false, 'hasKey' => PkiSection::pem($record, 'prv') !== '',
				'keyType' => $info === null ? '' : $info->keyType . ($info->keyType === 'RSA' ? ' ' . $info->keyBits : ''), 'digest' => $info?->digest ?? '',
				'autorenew' => array_key_exists('autorenew', $record), 'revoked' => $info !== null && isset($revoked[($record['caref'] ?? '') . ':' . $info->serialHex]),
				'inUse' => $usage->of($record['refid'])];
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['descr'], $b['descr']));
		return $rows;
	}

	/**
	 * @param array<string,mixed> $values the validated form values
	 * @return string the new certificate's reference
	 */
	public function create(DOMDocument $document, array $values, int $now): string {
		$section = new PkiSection($document, 'cert');
		$method = $values['method'];
		$record = ['refid' => PkiSection::newRefid($document), 'descr' => $this->descr($values)];
		$authorities = new PkiSection($document, 'ca');
		switch ($method) {
			case 'import':
				$record += ($values['import_type'] ?? 'x509') === 'pkcs12' ? $this->importPkcs12($document, $values) : $this->importPem($authorities, $values);
				break;
			case 'internal':
				$parent = $this->signingAuthority($authorities, (string)($values['caref'] ?? ''), 'caref');
				$days = $this->days($values['lifetime'] ?? null, 'lifetime');
				$this->withinParent($parent, $days, $now, 'lifetime');
				[$certificate, $key] = $this->ssl->issue($this->subject($values), $this->spec($values), $days, $this->type($values),
					$this->altNames($values), PkiSection::pem($parent, 'crt'), PkiSection::pem($parent, 'prv'), $this->authorities->nextSerial($authorities, $parent));
				$record += ['caref' => $parent['refid'], 'crt' => PkiSection::encode($certificate), 'prv' => PkiSection::encode($key)];
				break;
			case 'external':
				[$request, $key] = $this->ssl->request($this->subject($values, 'csr_'), $this->spec($values, 'csr_'), $this->type($values), $this->altNames($values));
				$record += ['csr' => PkiSection::encode($request), 'prv' => PkiSection::encode($key)];
				break;
			case 'sign':
				$record += $this->signRequest($document, $values, $now);
				break;
			default:
				throw new InvalidField('method', 'Choose a listed method.');
		}
		if (!empty($values['autorenew']) && isset($record['crt'])) {
			$record['autorenew'] = true;
		}
		if ($method !== 'import') {
			$record['type'] = $this->type($values);
		}
		$section->save($record);
		return $record['refid'];
	}

	/** @param array<string,mixed> $values */
	public function update(DOMDocument $document, string $refid, array $values): void {
		$section = new PkiSection($document, 'cert');
		$record = $section->find($refid) ?? throw new DomainException('The selected certificate is unavailable.');
		$changes = ['refid' => $refid, 'descr' => $this->descr($values)];
		if (PkiSection::pem($record, 'crt') !== '') {
			$changes['autorenew'] = !empty($values['autorenew']) ? true : null;
		}
		$certificate = trim((string)($values['cert'] ?? ''));
		$key = trim((string)($values['key'] ?? ''));
		if ($certificate !== '' || $key !== '') {
			$certificate = $certificate !== '' ? $this->validCertificate($certificate, 'cert') : PkiSection::pem($record, 'crt');
			$key = $key !== '' ? $this->normalisedKey($key, 'key') : PkiSection::pem($record, 'prv');
			if ($key !== '' && !$this->ssl->keyMatches($certificate, $key)) {
				throw new InvalidField('key', 'The private key does not belong to the certificate.');
			}
			$changes['crt'] = PkiSection::encode($certificate);
			if ($key !== '') {
				$changes['prv'] = PkiSection::encode($key);
			}
		}
		$section->save($changes);
	}

	/** Install the certificate an external authority issued for a pending signing request. @param array<string,mixed> $values */
	public function completeRequest(DOMDocument $document, string $refid, array $values): void {
		$section = new PkiSection($document, 'cert');
		$record = $section->find($refid) ?? throw new DomainException('The selected certificate is unavailable.');
		$request = PkiSection::pem($record, 'csr');
		if ($request === '') {
			throw new DomainException('This entry has no pending signing request.');
		}
		$certificate = $this->validCertificate(trim((string)($values['cert'] ?? '')), 'cert');
		if (!$this->ssl->requestMatchesKey($request, PkiSection::pem($record, 'prv')) || !$this->ssl->keyMatches($certificate, PkiSection::pem($record, 'prv'))) {
			throw new InvalidField('cert', 'The certificate does not match the signing request key.');
		}
		$changes = ['refid' => $refid, 'crt' => PkiSection::encode($certificate), 'csr' => null];
		if (isset($values['descr']) && $values['descr'] !== '') {
			$changes['descr'] = $this->descr($values);
		}
		$parent = $this->authorities->issuerOf(X509Info::fromPem($certificate), (new PkiSection($document, 'ca'))->all());
		$changes['caref'] = $parent['refid'] ?? null;
		$section->save($changes);
	}

	public function delete(DOMDocument $document, string $refid): void {
		$section = new PkiSection($document, 'cert');
		if ($section->find($refid) === null) {
			throw new DomainException('The selected certificate is unavailable.');
		}
		$blocking = (new CertificateUsage($document))->of($refid);
		if ($blocking !== []) {
			throw new DomainException('The certificate is in use by: ' . implode(', ', array_slice($blocking, 0, 5)) . (count($blocking) > 5 ? ' and more' : '') . '.');
		}
		$section->delete($refid);
	}

	/**
	 * @param string $part cert, key, csr or p12
	 * @return array{filename:string,content:string,encoding:string} text content, or base64 for a PKCS#12 file
	 */
	public function export(DOMDocument $document, string $refid, string $part, string $password = ''): array {
		$record = (new PkiSection($document, 'cert'))->find($refid) ?? throw new DomainException('The selected certificate is unavailable.');
		$name = Authorities::filename((string)($record['descr'] ?? 'certificate'));
		$certificate = PkiSection::pem($record, 'crt');
		$key = PkiSection::pem($record, 'prv');
		if ($part === 'p12') {
			if ($certificate === '' || $key === '') {
				throw new DomainException('A PKCS#12 file needs the certificate and its private key.');
			}
			$chain = $this->chain($document, $record);
			return ['filename' => $name . '.p12', 'content' => base64_encode($this->ssl->pkcs12($certificate, $key, $password, $chain)), 'encoding' => 'base64'];
		}
		$pem = match ($part) {
			'cert' => $certificate, 'key' => $key, 'csr' => PkiSection::pem($record, 'csr'), default => '',
		};
		if ($pem === '') {
			throw new DomainException('This entry has no ' . ($part === 'key' ? 'private key' : ($part === 'csr' ? 'signing request' : 'certificate')) . '.');
		}
		return ['filename' => $name . match ($part) { 'key' => '.key', 'csr' => '.csr', default => '.crt' }, 'content' => $pem, 'encoding' => 'text'];
	}

	/** @return list<CertificateExpiry> every authority and certificate with a validity period, for the daily expiry notice */
	public function expiries(DOMDocument $document): array {
		$revoked = $this->revokedSerials($document);
		$list = [];
		foreach (['ca', 'cert'] as $tag) {
			foreach ((new PkiSection($document, $tag))->all() as $record) {
				$pem = PkiSection::pem($record, 'crt');
				$info = $pem === '' ? null : $this->read($pem);
				if ($info !== null) {
					$list[] = new CertificateExpiry((string)($record['descr'] ?? $record['refid']), $info->notBefore, $info->notAfter,
						$tag === 'cert' && isset($revoked[($record['caref'] ?? '') . ':' . $info->serialHex]));
				}
			}
		}
		return $list;
	}

	/** @return array<string,true> "caref:SERIAL" of every revoked entry in the CRLs */
	private function revokedSerials(DOMDocument $document): array {
		$revoked = [];
		foreach ((new PkiSection($document, 'crl'))->all() as $crl) {
			foreach ($crl['cert'] ?? [] as $entry) {
				$serial = (string)($entry['serial'] ?? '');
				if ($serial === '' && isset($entry['crt'])) {
					$serial = $this->read(PkiSection::pem($entry, 'crt'))?->serialHex ?? '';
				}
				$revoked[($crl['caref'] ?? '') . ':' . strtoupper(ltrim($serial, '0'))] = true;
			}
		}
		return $revoked;
	}

	/** @param array<string,mixed> $values @return array<string,string> */
	private function importPem(PkiSection $authorities, array $values): array {
		$certificate = $this->validCertificate(trim((string)($values['cert'] ?? '')), 'cert');
		$key = trim((string)($values['key'] ?? ''));
		$record = ['crt' => PkiSection::encode($certificate)];
		if ($key !== '') {
			$key = $this->normalisedKey($key, 'key');
			if (!$this->ssl->keyMatches($certificate, $key)) {
				throw new InvalidField('key', 'The private key does not belong to the certificate.');
			}
			$record['prv'] = PkiSection::encode($key);
		}
		$parent = $this->authorities->issuerOf(X509Info::fromPem($certificate), $authorities->all());
		if ($parent !== null) {
			$record['caref'] = $parent['refid'];
		}
		return $record;
	}

	/** @param array<string,mixed> $values @return array<string,string> */
	private function importPkcs12(DOMDocument $document, array $values): array {
		$data = base64_decode((string)($values['pkcs12'] ?? ''), true);
		if ($data === false || $data === '') {
			throw new InvalidField('pkcs12', 'Choose a PKCS#12 file.');
		}
		try {
			$parts = $this->ssl->readPkcs12($data, (string)($values['pkcs12_pass'] ?? ''));
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('pkcs12', $error->getMessage());
		}
		$authorities = new PkiSection($document, 'ca');
		$certificate = $this->validCertificate(trim($parts['certificate']), 'pkcs12');
		$key = $this->normalisedKey($parts['key'], 'pkcs12');
		if (!$this->ssl->keyMatches($certificate, $key)) {
			throw new InvalidField('pkcs12', 'The private key does not belong to the certificate.');
		}
		if (!empty($values['pkcs12_intermediate'])) {
			foreach ($parts['chain'] as $pem) {
				$info = $this->read($pem);
				$known = array_filter($authorities->all(), fn(array $ca): bool => $this->read(PkiSection::pem($ca, 'crt'))?->fingerprint === $info?->fingerprint);
				if ($info !== null && $info->isCa && $known === []) {
					$authorities->save(['refid' => PkiSection::newRefid($document), 'descr' => $info->commonName ?: 'Imported authority',
						'crt' => PkiSection::encode($pem), 'serial' => '1']);
				}
			}
		}
		$record = ['crt' => PkiSection::encode($certificate), 'prv' => PkiSection::encode($key)];
		$parent = $this->authorities->issuerOf(X509Info::fromPem($certificate), $authorities->all());
		if ($parent !== null) {
			$record['caref'] = $parent['refid'];
		}
		return $record;
	}

	/** @param array<string,mixed> $values @return array<string,string> */
	private function signRequest(DOMDocument $document, array $values, int $now): array {
		$authorities = new PkiSection($document, 'ca');
		$parent = $this->signingAuthority($authorities, (string)($values['catosignwith'] ?? ''), 'catosignwith');
		$request = trim((string)($values['csrpaste'] ?? ''));
		$key = trim((string)($values['keypaste'] ?? ''));
		$selected = (string)($values['csrtosign'] ?? '');
		if ($selected !== '' && $selected !== 'new') {
			$pending = (new PkiSection($document, 'cert'))->find($selected);
			if ($pending === null || PkiSection::pem($pending, 'csr') === '') {
				throw new InvalidField('csrtosign', 'Choose a pending signing request.');
			}
			$request = PkiSection::pem($pending, 'csr');
			$key = PkiSection::pem($pending, 'prv');
		}
		if ($request === '') {
			throw new InvalidField('csrpaste', 'Paste a signing request or choose a pending one.');
		}
		try {
			$this->ssl->requestSubject($request);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('csrpaste', $error->getMessage());
		}
		$days = $this->days($values['csrsign_lifetime'] ?? null, 'csrsign_lifetime');
		$this->withinParent($parent, $days, $now, 'csrsign_lifetime');
		$digest = (string)($values['csrsign_digest_alg'] ?? 'sha256');
		if (!in_array($digest, KeySpec::DIGESTS, true)) {
			throw new InvalidField('csrsign_digest_alg', 'Choose a listed digest.');
		}
		$certificate = $this->ssl->signRequest($request, PkiSection::pem($parent, 'crt'), PkiSection::pem($parent, 'prv'), $days, $digest,
			$this->type($values), $this->altNames($values), $this->authorities->nextSerial($authorities, $parent));
		$record = ['caref' => $parent['refid'], 'crt' => PkiSection::encode($certificate)];
		if ($key !== '') {
			$key = $this->normalisedKey($key, 'keypaste');
			if (!$this->ssl->keyMatches($certificate, $key)) {
				throw new InvalidField('keypaste', 'The private key does not belong to the signing request.');
			}
			$record['prv'] = PkiSection::encode($key);
		}
		return $record;
	}

	/** @param array<string,mixed> $values */
	private function descr(array $values): string {
		$descr = trim((string)($values['descr'] ?? ''));
		if ($descr === '' || strlen($descr) > 128 || preg_match('/[\x00-\x1F\x7F]/', $descr) === 1) {
			throw new InvalidField('descr', 'Enter a descriptive name of up to 128 characters.');
		}
		return $descr;
	}

	private function days(mixed $days, string $field): int {
		if (!is_int($days) || $days < 1 || $days > self::MAX_DAYS) {
			throw new InvalidField($field, 'Enter a lifetime of 1 to ' . self::MAX_DAYS . ' days.');
		}
		return $days;
	}

	/** @param array<string,mixed> $values */
	private function type(array $values): string {
		$type = $values['type'] ?? 'user';
		if (!in_array($type, OpenSslOperations::TYPES, true)) {
			throw new InvalidField('type', 'Choose a listed certificate type.');
		}
		return $type;
	}

	/** @param array<string,mixed> $values */
	private function subject(array $values, string $prefix = ''): Subject {
		return Subject::fromValues($values, $prefix);
	}

	/** @param array<string,mixed> $values */
	private function spec(array $values, string $prefix = ''): KeySpec {
		try {
			return KeySpec::fromValues($values, $prefix);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField($prefix . 'keytype', $error->getMessage());
		}
	}

	/**
	 * @param array<string,mixed> $values
	 * @return list<AltName>
	 */
	private function altNames(array $values): array {
		$names = [];
		foreach ($values['altnames'] ?? [] as $index => $row) {
			try {
				$names[] = new AltName((string)($row['type'] ?? ''), (string)($row['value'] ?? ''));
			} catch (InvalidArgumentException $error) {
				throw new InvalidField('altnames', 'Alternative name ' . ($index + 1) . ': ' . $error->getMessage());
			}
		}
		return $names;
	}

	/**
	 * @param PkiSection $authorities
	 * @return array<string,mixed>
	 */
	private function signingAuthority(PkiSection $authorities, string $refid, string $field): array {
		$authority = $authorities->find($refid);
		if ($authority === null || PkiSection::pem($authority, 'prv') === '') {
			throw new InvalidField($field, 'Choose a certificate authority that has a private key.');
		}
		return $authority;
	}

	/** @param array<string,mixed> $parent */
	private function withinParent(array $parent, int $days, int $now, string $field): void {
		$info = $this->read(PkiSection::pem($parent, 'crt'));
		if ($info === null || $now + $days * 86400 > $info->notAfter) {
			throw new InvalidField($field, 'The certificate would outlive the authority that signs it. Enter a shorter lifetime.');
		}
	}

	private function validCertificate(string $pem, string $field): string {
		try {
			X509Info::fromPem($pem);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField($field, $error->getMessage());
		}
		return $pem;
	}

	private function normalisedKey(string $key, string $field): string {
		try {
			return $this->ssl->normaliseKey($key);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField($field, $error->getMessage());
		}
	}

	private function read(string $pem): ?X509Info {
		try {
			return $pem === '' ? null : X509Info::fromPem($pem);
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	/**
	 * @param list<array<string,mixed>> $authorities
	 */
	private function description(array $authorities, string $refid): ?string {
		foreach ($authorities as $authority) {
			if ($authority['refid'] === $refid) {
				return (string)($authority['descr'] ?? '');
			}
		}
		return null;
	}

	/**
	 * @param array<string,mixed> $record
	 * @return list<string> the authority chain above a certificate, nearest first, without the root
	 */
	private function chain(DOMDocument $document, array $record): array {
		$authorities = new PkiSection($document, 'ca');
		$chain = [];
		$refid = (string)($record['caref'] ?? '');
		for ($depth = 0; $refid !== '' && $depth < 8; $depth++) {
			$authority = $authorities->find($refid);
			if ($authority === null) {
				break;
			}
			$chain[] = PkiSection::pem($authority, 'crt');
			$refid = (string)($authority['caref'] ?? '');
		}
		return array_values(array_filter($chain));
	}
}
