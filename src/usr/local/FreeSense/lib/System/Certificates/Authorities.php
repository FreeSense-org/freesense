<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;
use DomainException;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Certificate authorities (`ca` sections): import, create an internal root, create an intermediate, edit, export and delete.
 * Callers hold the configuration transaction and the privilege; this class never reads the request.
 */
final readonly class Authorities {
	public const array METHODS = ['internal', 'intermediate', 'existing'];
	public const int MAX_DAYS = 7300;

	public function __construct(private OpenSslOperations $ssl) {}

	/** @return list<array<string,mixed>> the rows of the list page. No key material is returned. */
	public function rows(DOMDocument $document, int $now): array {
		$usage = new CertificateUsage($document);
		$all = (new PkiSection($document, 'ca'))->all();
		$certificates = (new PkiSection($document, 'cert'))->all();
		$rows = [];
		foreach ($all as $record) {
			$info = $this->info($record);
			$refid = $record['refid'];
			$parent = isset($record['caref']) ? $this->find($all, (string)$record['caref']) : null;
			$rows[] = ['refid' => $refid, 'descr' => $record['descr'] ?? '', 'internal' => PkiSection::pem($record, 'prv') !== '',
				'intermediate' => $parent !== null, 'issuer' => $parent !== null ? ($parent['descr'] ?? '') : (($info?->selfSigned ?? false) ? 'self-signed' : 'external'),
				'certificates' => count(array_filter($certificates, static fn(array $cert): bool => ($cert['caref'] ?? '') === $refid)),
				'subject' => $info?->subject ?? '', 'serialNumber' => $info?->serialHex ?? '', 'validFrom' => $info?->notBefore, 'validUntil' => $info?->notAfter,
				'expired' => $info?->expired($now) ?? false, 'keyType' => $info === null ? '' : $info->keyType . ($info->keyType === 'RSA' ? ' ' . $info->keyBits : ''),
				'digest' => $info?->digest ?? '', 'trust' => array_key_exists('trust', $record), 'randomserial' => array_key_exists('randomserial', $record),
				'serial' => (int)($record['serial'] ?? 1), 'inUse' => $usage->of($refid)];
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['descr'], $b['descr']));
		return $rows;
	}

	/**
	 * @param array<string,mixed> $values the validated form values
	 * @return string the new authority's reference
	 */
	public function create(DOMDocument $document, array $values, int $now): string {
		$section = new PkiSection($document, 'ca');
		$method = $values['method'];
		$descr = $this->description($values);
		$record = ['refid' => PkiSection::newRefid($document), 'descr' => $descr];
		if ($method === 'existing') {
			$certificate = trim((string)($values['cert'] ?? ''));
			$info = $this->importable($certificate, $section->all());
			$key = trim((string)($values['key'] ?? ''));
			if ($key !== '') {
				$key = $this->matchingKey($certificate, $key, 'key');
				$record['prv'] = PkiSection::encode($key);
			}
			$record['crt'] = PkiSection::encode($certificate);
			$parent = $this->issuerOf($info, $section->all());
			if ($parent !== null) {
				$record['caref'] = $parent['refid'];
			}
			$record['serial'] = (string)$this->serial($values['serial'] ?? 1);
		} else {
			$days = $this->days($values, self::MAX_DAYS);
			$subject = Subject::fromValues($values);
			$spec = $this->spec($values);
			if ($method === 'intermediate') {
				$parent = $section->find((string)($values['caref'] ?? ''));
				if ($parent === null || PkiSection::pem($parent, 'prv') === '') {
					throw new InvalidField('caref', 'Choose a certificate authority that has a private key.');
				}
				$parentCertificate = PkiSection::pem($parent, 'crt');
				$parentInfo = X509Info::fromPem($parentCertificate);
				if ($now + $days * 86400 > $parentInfo->notAfter) {
					throw new InvalidField('lifetime', 'The authority would outlive the authority that signs it. Enter a shorter lifetime.');
				}
				[$certificate, $key] = $this->ssl->issue($subject, $spec, $days, 'ca', [], $parentCertificate, PkiSection::pem($parent, 'prv'), $this->nextSerial($section, $parent));
				$record['caref'] = $parent['refid'];
			} else {
				[$certificate, $key] = $this->ssl->issue($subject, $spec, $days, 'ca', []);
			}
			$record += ['crt' => PkiSection::encode($certificate), 'prv' => PkiSection::encode($key), 'serial' => '1'];
		}
		if (!empty($values['randomserial'])) {
			$record['randomserial'] = true;
		}
		if (!empty($values['trust'])) {
			$record['trust'] = true;
		}
		$section->save($record);
		return $record['refid'];
	}

	/** @param array<string,mixed> $values */
	public function update(DOMDocument $document, string $refid, array $values): void {
		$section = new PkiSection($document, 'ca');
		$record = $section->find($refid) ?? throw new DomainException('The selected certificate authority is unavailable.');
		$changes = ['refid' => $refid, 'descr' => $this->description($values), 'trust' => !empty($values['trust']) ? true : null,
			'randomserial' => !empty($values['randomserial']) ? true : null];
		if (isset($values['serial']) && $values['serial'] !== '') {
			$changes['serial'] = (string)$this->serial($values['serial']);
		}
		$key = trim((string)($values['key'] ?? ''));
		if ($key !== '') {
			$changes['prv'] = PkiSection::encode($this->matchingKey(PkiSection::pem($record, 'crt'), $key, 'key'));
		}
		$section->save($changes);
	}

	public function delete(DOMDocument $document, string $refid): void {
		$section = new PkiSection($document, 'ca');
		if ($section->find($refid) === null) {
			throw new DomainException('The selected certificate authority is unavailable.');
		}
		$usage = new CertificateUsage($document);
		$blocking = $usage->of($refid);
		$blocking = array_values(array_filter($blocking, static fn(string $use): bool => !str_starts_with($use, 'Revocation list: ')));
		if ($blocking !== []) {
			throw new DomainException('The authority is in use by: ' . implode(', ', array_slice($blocking, 0, 5)) . (count($blocking) > 5 ? ' and more' : '') . '.');
		}
		$crls = new PkiSection($document, 'crl');
		foreach ($crls->all() as $crl) {
			if (($crl['caref'] ?? '') === $refid) {
				$crls->delete($crl['refid']);
			}
		}
		$section->delete($refid);
	}

	/** @return array{filename:string,content:string} PEM of the certificate or the private key */
	public function export(DOMDocument $document, string $refid, string $part): array {
		$record = (new PkiSection($document, 'ca'))->find($refid) ?? throw new DomainException('The selected certificate authority is unavailable.');
		$pem = PkiSection::pem($record, $part === 'key' ? 'prv' : 'crt');
		if ($pem === '') {
			throw new DomainException('This authority has no private key.');
		}
		return ['filename' => self::filename((string)($record['descr'] ?? 'authority')) . ($part === 'key' ? '.key' : '.crt'), 'content' => $pem];
	}

	/** The next serial number an authority hands out (random when so configured); sequential serials are advanced in the record. */
	public function nextSerial(PkiSection $section, array $authority): int {
		if (array_key_exists('randomserial', $authority)) {
			return random_int(1, PHP_INT_MAX >> 1);
		}
		$serial = max(1, (int)($authority['serial'] ?? 1));
		$section->save(['refid' => $authority['refid'], 'serial' => (string)($serial + 1)]);
		return $serial;
	}

	public static function filename(string $name): string {
		$clean = trim(preg_replace('/[^A-Za-z0-9._-]+/', '-', $name) ?? '', '-.');
		return $clean === '' ? 'certificate' : substr($clean, 0, 64);
	}

	/** @param array<string,mixed> $values */
	private function description(array $values): string {
		$descr = trim((string)($values['descr'] ?? ''));
		if ($descr === '' || strlen($descr) > 128 || preg_match('/[\x00-\x1F\x7F]/', $descr) === 1) {
			throw new InvalidField('descr', 'Enter a descriptive name of up to 128 characters.');
		}
		return $descr;
	}

	/** @param array<string,mixed> $values */
	private function days(array $values, int $max): int {
		$days = $values['lifetime'] ?? null;
		if (!is_int($days) || $days < 1 || $days > $max) {
			throw new InvalidField('lifetime', 'Enter a lifetime of 1 to ' . $max . ' days.');
		}
		return $days;
	}

	/** @param array<string,mixed> $values */
	private function spec(array $values): KeySpec {
		try {
			return KeySpec::fromValues($values);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('keytype', $error->getMessage());
		}
	}

	private function serial(mixed $serial): int {
		if (!is_int($serial) && !(is_string($serial) && ctype_digit($serial))) {
			throw new InvalidField('serial', 'Enter a positive whole number.');
		}
		$serial = (int)$serial;
		if ($serial < 1 || $serial > PHP_INT_MAX >> 1) {
			throw new InvalidField('serial', 'Enter a positive whole number.');
		}
		return $serial;
	}

	/** @param list<array<string,mixed>> $existing */
	private function importable(string $certificate, array $existing): X509Info {
		try {
			$info = X509Info::fromPem($certificate);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('cert', $error->getMessage());
		}
		if (!$info->isCa) {
			throw new InvalidField('cert', 'This certificate is not a certificate authority (CA:TRUE is missing).');
		}
		foreach ($existing as $record) {
			if ($this->info($record)?->fingerprint === $info->fingerprint) {
				throw new InvalidField('cert', 'This authority is already imported.');
			}
		}
		return $info;
	}

	private function matchingKey(string $certificate, string $key, string $field): string {
		try {
			$normalised = $this->ssl->normaliseKey($key);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField($field, $error->getMessage());
		}
		if (!$this->ssl->keyMatches($certificate, $normalised)) {
			throw new InvalidField($field, 'The private key does not belong to the certificate.');
		}
		return $normalised;
	}

	/**
	 * @param list<array<string,mixed>> $all
	 * @return array<string,mixed>|null the stored authority that signed a certificate, found by subject and signature
	 */
	public function issuerOf(X509Info $info, array $all): ?array {
		foreach ($all as $candidate) {
			$parent = PkiSection::pem($candidate, 'crt');
			$info2 = $parent === '' ? null : X509Info::fromPem($parent);
			if ($info2 !== null && $info2->subject === $info->issuer && $info2->fingerprint !== $info->fingerprint) {
				return $candidate;
			}
		}
		return null;
	}

	/** @param array<string,mixed> $record */
	private function info(array $record): ?X509Info {
		$pem = PkiSection::pem($record, 'crt');
		try {
			return $pem === '' ? null : X509Info::fromPem($pem);
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	/**
	 * @param list<array<string,mixed>> $all
	 * @return array<string,mixed>|null
	 */
	private function find(array $all, string $refid): ?array {
		foreach ($all as $record) {
			if ($record['refid'] === $refid) {
				return $record;
			}
		}
		return null;
	}
}
