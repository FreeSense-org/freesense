<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;
use DomainException;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Certificate revocation lists (`crl` sections): create an internal list or import an existing one, revoke and reinstate
 * certificates with a reason, export and delete. An internal list is rebuilt with openssl after every change.
 */
final readonly class Revocations {
	public const array METHODS = ['internal', 'existing'];
	public const int MAX_DAYS = 3650;

	public function __construct(private CrlBuilder $builder) {}

	/** @return list<array<string,mixed>> one row per authority with its lists and the certificates that can still be revoked */
	public function rows(DOMDocument $document): array {
		$usage = new CertificateUsage($document);
		$certificates = (new PkiSection($document, 'cert'))->all();
		$crls = (new PkiSection($document, 'crl'))->all();
		$rows = [];
		foreach ((new PkiSection($document, 'ca'))->all() as $authority) {
			$refid = $authority['refid'];
			$lists = [];
			$revoked = [];
			foreach ($crls as $crl) {
				if (($crl['caref'] ?? '') !== $refid) {
					continue;
				}
				$entries = array_map(fn(array $entry): array => $this->entry($entry), $crl['cert'] ?? []);
				foreach ($entries as $entry) {
					$revoked[$entry['serial']] = true;
				}
				$lists[] = ['refid' => $crl['refid'], 'descr' => $crl['descr'] ?? '', 'method' => $crl['method'] ?? 'internal',
					'lifetime' => (int)($crl['lifetime'] ?? 0), 'serial' => (int)($crl['serial'] ?? 1), 'revoked' => $entries,
					'inUse' => $usage->of($crl['refid'])];
			}
			$candidates = [];
			foreach ($certificates as $certificate) {
				$info = $this->info($certificate);
				if (($certificate['caref'] ?? '') === $refid && $info !== null && !isset($revoked[$info->serialHex])) {
					$candidates[] = ['refid' => $certificate['refid'], 'descr' => $certificate['descr'] ?? '', 'serial' => $info->serialHex];
				}
			}
			$rows[] = ['refid' => $refid, 'descr' => $authority['descr'] ?? '', 'internal' => PkiSection::pem($authority, 'prv') !== '',
				'crls' => $lists, 'candidates' => $candidates];
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['descr'], $b['descr']));
		return $rows;
	}

	/**
	 * @param array<string,mixed> $values
	 * @return string the new list's reference
	 */
	public function create(DOMDocument $document, array $values, int $now): string {
		$authority = (new PkiSection($document, 'ca'))->find((string)($values['caref'] ?? '')) ?? throw new InvalidField('caref', 'Choose a certificate authority.');
		$record = ['refid' => PkiSection::newRefid($document), 'descr' => $this->descr($values), 'caref' => $authority['refid'], 'method' => $values['method']];
		if ($values['method'] === 'existing') {
			$record['text'] = PkiSection::encode($this->imported($values, $authority));
		} else {
			if (PkiSection::pem($authority, 'prv') === '') {
				throw new InvalidField('method', 'This authority has no private key, so it cannot issue an internal list. Import an existing one.');
			}
			$record['lifetime'] = (string)$this->days($values);
			$record['serial'] = (string)max(1, (int)($values['serial'] ?? 1));
			$record = array_merge($record, $this->rebuilt($authority, $record, [], $now));
		}
		(new PkiSection($document, 'crl'))->save($record);
		return $record['refid'];
	}

	/** @param array<string,mixed> $values */
	public function update(DOMDocument $document, string $refid, array $values, int $now): void {
		$section = new PkiSection($document, 'crl');
		$record = $section->find($refid) ?? throw new DomainException('The selected revocation list is unavailable.');
		$authority = (new PkiSection($document, 'ca'))->find((string)$record['caref']) ?? throw new DomainException('The authority of this list is unavailable.');
		$changes = ['refid' => $refid, 'descr' => $this->descr($values)];
		if (($record['method'] ?? 'internal') === 'existing') {
			if (trim((string)($values['crltext'] ?? '')) !== '') {
				$changes['text'] = PkiSection::encode($this->imported($values, $authority));
			}
		} else {
			$changes['lifetime'] = (string)$this->days($values);
			$changes['serial'] = (string)max(1, (int)($values['serial'] ?? $record['serial'] ?? 1));
			$changes = array_merge($changes, $this->rebuilt($authority, $changes + $record, $record['cert'] ?? [], $now));
		}
		$section->save($changes);
	}

	public function delete(DOMDocument $document, string $refid): void {
		$section = new PkiSection($document, 'crl');
		if ($section->find($refid) === null) {
			throw new DomainException('The selected revocation list is unavailable.');
		}
		$blocking = (new CertificateUsage($document))->of($refid);
		if ($blocking !== []) {
			throw new DomainException('The revocation list is in use by: ' . implode(', ', array_slice($blocking, 0, 5)) . '.');
		}
		$section->delete($refid);
	}

	/**
	 * Add certificates, chosen or given by serial number, to an internal list.
	 * @param list<string> $certificates references of certificates signed by the list's authority
	 * @param string $serials decimal serial numbers separated by spaces
	 * @return int how many entries were added
	 */
	public function revoke(DOMDocument $document, string $refid, array $certificates, string $serials, int $reason, int $now): int {
		[$section, $record, $authority] = $this->internal($document, $refid);
		if (!array_key_exists($reason, CrlBuilder::REASONS)) {
			throw new InvalidField('crlreason', 'Choose a listed reason.');
		}
		$entries = $record['cert'] ?? [];
		$known = array_column(array_map(fn(array $entry): array => $this->entry($entry), $entries), 'serial');
		$added = [];
		foreach (array_unique($certificates) as $certificateRef) {
			$certificate = (new PkiSection($document, 'cert'))->find($certificateRef);
			$info = $certificate === null ? null : $this->info($certificate);
			if ($certificate === null || $info === null || ($certificate['caref'] ?? '') !== $record['caref']) {
				throw new InvalidField('certref', 'Choose certificates signed by this authority.');
			}
			$added[] = ['refid' => $certificateRef, 'descr' => $certificate['descr'] ?? '', 'serial' => $info->serialHex];
		}
		foreach (preg_split('/\s+/', trim($serials), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $serial) {
			if (preg_match('/\A[0-9]{1,48}\z/', $serial) !== 1) {
				throw new InvalidField('revokeserial', 'Enter decimal serial numbers separated by spaces.');
			}
			$added[] = ['refid' => '', 'descr' => 'Serial ' . $serial, 'serial' => self::hexOf($serial)];
		}
		$added = array_values(array_filter($added, static fn(array $entry): bool => !in_array($entry['serial'], $known, true)));
		if ($added === []) {
			throw new InvalidField('certref', 'Choose a certificate or enter a serial number that is not revoked yet.');
		}
		foreach ($added as $entry) {
			$entries[] = $entry + ['revoke_time' => (string)$now, 'reason' => (string)$reason];
		}
		$section->save(['refid' => $refid, 'cert' => $entries] + $this->rebuilt($authority, $record, $entries, $now));
		return count($added);
	}

	/** Remove one entry (by serial number, hexadecimal) from an internal list. */
	public function reinstate(DOMDocument $document, string $refid, string $serial, int $now): void {
		[$section, $record, $authority] = $this->internal($document, $refid);
		$kept = array_values(array_filter($record['cert'] ?? [], fn(array $entry): bool => $this->entry($entry)['serial'] !== strtoupper($serial)));
		if (count($kept) === count($record['cert'] ?? [])) {
			throw new DomainException('That certificate is not on the list.');
		}
		$section->save(['refid' => $refid, 'cert' => $kept === [] ? null : $kept] + $this->rebuilt($authority, $record, $kept, $now));
	}

	/** @return array{filename:string,content:string} */
	public function export(DOMDocument $document, string $refid): array {
		$record = (new PkiSection($document, 'crl'))->find($refid) ?? throw new DomainException('The selected revocation list is unavailable.');
		return ['filename' => Authorities::filename((string)($record['descr'] ?? 'revocation-list')) . '.crl', 'content' => PkiSection::pem($record, 'text')];
	}

	/** @return array{0:PkiSection,1:array<string,mixed>,2:array<string,mixed>} */
	private function internal(DOMDocument $document, string $refid): array {
		$section = new PkiSection($document, 'crl');
		$record = $section->find($refid) ?? throw new DomainException('The selected revocation list is unavailable.');
		if (($record['method'] ?? 'internal') !== 'internal') {
			throw new DomainException('An imported revocation list cannot be changed here.');
		}
		$authority = (new PkiSection($document, 'ca'))->find((string)$record['caref']) ?? throw new DomainException('The authority of this list is unavailable.');
		return [$section, $record, $authority];
	}

	/**
	 * Build the list text for the entries and advance the list serial.
	 * @param array<string,mixed> $authority
	 * @param array<string,mixed> $record
	 * @param list<array<string,string>> $entries
	 * @return array{text:string,serial:string}
	 */
	private function rebuilt(array $authority, array $record, array $entries, int $now): array {
		$number = max(1, (int)($record['serial'] ?? 1));
		try {
			$pem = $this->builder->build(PkiSection::pem($authority, 'crt'), PkiSection::pem($authority, 'prv'),
				array_map(fn(array $entry): array => ['serial' => $this->entry($entry)['serial'], 'time' => (int)($entry['revoke_time'] ?? $now),
					'reason' => (int)($entry['reason'] ?? -1), 'subject' => (string)($entry['descr'] ?? '')], $entries),
				max(1, (int)($record['lifetime'] ?? 365)), $number, 'sha256');
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('lifetime', $error->getMessage());
		}
		return ['text' => PkiSection::encode($pem), 'serial' => (string)($number + 1)];
	}

	/** @param array<string,mixed> $values @param array<string,mixed> $authority */
	private function imported(array $values, array $authority): string {
		$text = trim((string)($values['crltext'] ?? ''));
		try {
			$details = $this->builder->inspect($text, PkiSection::pem($authority, 'crt'));
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('crltext', $error->getMessage());
		}
		if (!$details['verified']) {
			throw new InvalidField('crltext', 'The list is not signed by the selected certificate authority.');
		}
		return $text;
	}

	/** @param array<string,mixed> $values */
	private function descr(array $values): string {
		$descr = trim((string)($values['descr'] ?? ''));
		if ($descr === '' || strlen($descr) > 128 || preg_match('/[\x00-\x1F\x7F]/', $descr) === 1) {
			throw new InvalidField('descr', 'Enter a descriptive name of up to 128 characters.');
		}
		return $descr;
	}

	/** @param array<string,mixed> $values */
	private function days(array $values): int {
		$days = $values['lifetime'] ?? null;
		if (!is_int($days) || $days < 1 || $days > self::MAX_DAYS) {
			throw new InvalidField('lifetime', 'Enter a lifetime of 1 to ' . self::MAX_DAYS . ' days.');
		}
		return $days;
	}

	/**
	 * @param array<string,string> $entry a stored revoked entry: a bare serial or a copy of the certificate as the pinned release kept it
	 * @return array{refid:string,descr:string,serial:string,time:int,reason:int}
	 */
	private function entry(array $entry): array {
		$serial = (string)($entry['serial'] ?? '');
		if ($serial === '' && isset($entry['crt'])) {
			$serial = $this->info($entry)?->serialHex ?? '';
		}
		return ['refid' => (string)($entry['refid'] ?? ''), 'descr' => (string)($entry['descr'] ?? ''), 'serial' => strtoupper(ltrim($serial, '0')) ?: '0',
			'time' => (int)($entry['revoke_time'] ?? 0), 'reason' => (int)($entry['reason'] ?? -1)];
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

	/** Convert a decimal serial number of any length to upper-case hexadecimal without leading zeros. */
	private static function hexOf(string $decimal): string {
		$digits = str_split(ltrim($decimal, '0') ?: '0');
		$hex = '';
		while ($digits !== ['0'] && $digits !== []) {
			$remainder = 0;
			$next = [];
			foreach ($digits as $digit) {
				$value = $remainder * 10 + (int)$digit;
				$next[] = intdiv($value, 16);
				$remainder = $value % 16;
			}
			$hex = dechex($remainder) . $hex;
			$digits = str_split(ltrim(implode('', $next), '0') ?: '0');
		}
		return strtoupper($hex) ?: '0';
	}
}
