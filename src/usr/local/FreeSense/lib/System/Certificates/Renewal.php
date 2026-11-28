<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;
use DomainException;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Renew or reissue an authority or certificate (the pinned Renew page): the same subject and names, a fresh validity period,
 * optionally the same key and serial number. Strict security lifts weak digests, short keys and long lifetimes to the secure values.
 */
final readonly class Renewal {
	public const array TYPES = ['ca', 'cert'];
	/** The longest lifetime in days that strict security keeps: certificates 398, authorities 3650. */
	public const array SECURE_DAYS = ['ca' => 3650, 'cert' => 398];
	private const array CURVE_OF_BITS = [256 => 'prime256v1', 384 => 'secp384r1', 521 => 'secp521r1'];

	public function __construct(private OpenSslOperations $ssl, private Authorities $authorities) {}

	/**
	 * What a renewal shows before it runs.
	 * @return
	 * array{descr:string,subject:string,serial:string,subjectKeyId:string,purpose:string,issuer:string,canRenew:bool,reason:string,rows:list<array{property:string,current:string,secure:string,changes:bool}>}
	 */
	public function plan(DOMDocument $document, string $type, string $refid): array {
		[$record, $info] = $this->target($document, $type, $refid);
		$secure = $this->secure($type, $info);
		$rows = [
			['property' => 'Key', 'current' => $info->keyType . ($info->keyType === 'RSA' ? ' ' . $info->keyBits : ' ' . $info->keyBits . ' bit'), 'secure' => $secure['key'],
				'changes' => $info->keyType === 'RSA' && $info->keyBits < 2048],
			['property' => 'Digest algorithm', 'current' => $info->digest, 'secure' => $secure['digest'], 'changes' => !in_array($info->digest, KeySpec::DIGESTS, true)],
			['property' => 'Lifetime (days)', 'current' => (string)$info->days(), 'secure' => (string)$secure['days'], 'changes' => $info->days() > $secure['days']],
		];
		$reason = '';
		try {
			$this->signer($document, $type, $record, $info);
		} catch (DomainException $error) {
			$reason = $error->getMessage();
		}
		return ['descr' => (string)($record['descr'] ?? ''), 'subject' => $info->subject, 'serial' => $info->serialHex, 'subjectKeyId' => $info->subjectKeyId,
			'purpose' => $info->purpose, 'issuer' => $info->issuer, 'canRenew' => $reason === '' && PkiSection::pem($record, 'prv') !== '', 'reason' => $reason !== '' ? $reason
				: (PkiSection::pem($record, 'prv') === '' ? 'There is no private key, so this entry cannot be renewed here.' : ''), 'rows' => $rows];
	}

	/** @return string the new serial number in hexadecimal */
	public function renew(DOMDocument $document, string $type, string $refid, bool $reuseKey, bool $reuseSerial, bool $strict, int $now): string {
		[$record, $info] = $this->target($document, $type, $refid);
		$key = PkiSection::pem($record, 'prv');
		if ($key === '') {
			throw new DomainException('There is no private key, so this entry cannot be renewed here.');
		}
		$secure = $this->secure($type, $info);
		$weakKey = $info->keyType === 'RSA' && $info->keyBits < 2048;
		$newKey = !$reuseKey || ($strict && $weakKey);
		if ($newKey && $type === 'ca' && ($this->hasIssued($document, $refid))) {
			throw new InvalidField('reusekey', 'This authority has issued certificates or lists, so its key must be reused. Create a new authority instead.');
		}
		$days = $strict ? min($info->days(), $secure['days']) : $info->days();
		$digest = in_array($info->digest, KeySpec::DIGESTS, true) ? $info->digest : 'sha256';
		if ($newKey) {
			$key = $this->ssl->newPrivateKey($info->keyType === 'RSA' ? new KeySpec('RSA',
				array_find(KeySpec::RSA_BITS, static fn(int $bits): bool => $bits >= $info->keyBits) ?? 4096, digest: $digest)
				: new KeySpec('ECDSA', 2048, self::CURVE_OF_BITS[$info->keyBits] ?? 'prime256v1', $digest));
		}
		[$parent, $parentRecord] = $this->signer($document, $type, $record, $info);
		$authorities = new PkiSection($document, 'ca');
		$serial = $reuseSerial ? $this->reusable($info) : ($parentRecord === null ? random_int(1, PHP_INT_MAX >> 1) : $this->authorities->nextSerial($authorities, $parentRecord));
		if ($parentRecord !== null && $now + $days * 86400 > ($this->parentInfo($parentRecord)?->notAfter ?? 0)) {
			throw new DomainException('The renewed validity would outlive the authority that signs it.');
		}
		$certificate = $this->ssl->reissue($key, $this->subjectOf(PkiSection::pem($record, 'crt')), $days, $digest, $info->purpose === 'ca' ? 'ca' : $info->purpose,
			$this->altNames($info), $parent === null ? null : PkiSection::pem($parent, 'crt'), $parent === null ? null : PkiSection::pem($parent, 'prv'), $serial);
		(new PkiSection($document, $type))->save(['refid' => $refid, 'crt' => PkiSection::encode($certificate), 'prv' => PkiSection::encode($key)]);
		return X509Info::fromPem($certificate)->serialHex;
	}

	/**
	 * @return array{0:array<string,mixed>,1:X509Info}
	 */
	private function target(DOMDocument $document, string $type, string $refid): array {
		if (!in_array($type, self::TYPES, true)) {
			throw new DomainException('Choose an authority or a certificate to renew.');
		}
		$record = (new PkiSection($document, $type))->find($refid) ?? throw new DomainException('The selected entry is unavailable.');
		try {
			return [$record, X509Info::fromPem(PkiSection::pem($record, 'crt'))];
		} catch (InvalidArgumentException) {
			throw new DomainException('This entry has no certificate to renew yet.');
		}
	}

	/** @return array{key:string,digest:string,days:int} */
	private function secure(string $type, X509Info $info): array {
		return ['key' => $info->keyType === 'RSA' ? 'RSA ' . max(2048, $info->keyBits) : $info->keyType . ' ' . $info->keyBits . ' bit',
			'digest' => in_array($info->digest, KeySpec::DIGESTS, true) ? $info->digest : 'sha256', 'days' => self::SECURE_DAYS[$type]];
	}

	/**
	 * The authority that signs the renewed certificate: its stored issuer, or itself when it is self-signed.
	 * @param array<string,mixed> $record
	 * @return array{0:?array<string,mixed>,1:?array<string,mixed>} the parent record twice, both null when self-signed
	 */
	private function signer(DOMDocument $document, string $type, array $record, X509Info $info): array {
		$refid = (string)($record['caref'] ?? '');
		if ($refid === '') {
			if (!$info->selfSigned) {
				throw new DomainException('The issuer of this entry is not known here, so it cannot be renewed.');
			}
			return [null, null];
		}
		$parent = (new PkiSection($document, 'ca'))->find($refid);
		if ($parent === null || PkiSection::pem($parent, 'prv') === '') {
			throw new DomainException('The issuing authority has no private key here, so this entry cannot be renewed.');
		}
		return [$parent, $parent];
	}

	/** @param array<string,mixed> $parent */
	private function parentInfo(array $parent): ?X509Info {
		try {
			return X509Info::fromPem(PkiSection::pem($parent, 'crt'));
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	private function hasIssued(DOMDocument $document, string $refid): bool {
		foreach (['ca', 'cert', 'crl'] as $tag) {
			foreach ((new PkiSection($document, $tag))->all() as $record) {
				if (($record['caref'] ?? '') === $refid) {
					return true;
				}
			}
		}
		return false;
	}

	private function reusable(X509Info $info): int {
		if (strlen($info->serialHex) > 16 || !is_int(hexdec($info->serialHex))) {
			throw new InvalidField('reuseserial', 'This serial number is too long to reuse. Clear the option.');
		}
		return max(1, (int)hexdec($info->serialHex));
	}

	/** @return array<string,mixed> */
	private function subjectOf(string $pem): array {
		$parsed = openssl_x509_parse($pem);
		return $parsed === false ? [] : $parsed['subject'];
	}

	/** @return list<AltName> */
	private function altNames(X509Info $info): array {
		$names = [];
		foreach ($info->altNames as $entry) {
			[$kind, $value] = array_pad(explode(':', $entry, 2), 2, '');
			$type = match (trim($kind)) { 'DNS' => 'DNS', 'IP Address' => 'IP', 'URI' => 'URI', 'email' => 'email', default => null };
			if ($type !== null) {
				$names[] = new AltName($type, trim($value));
			}
		}
		return $names;
	}
}
