<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use FreeSense\Validation\InvalidField;

/** The distinguished name of a certificate: the pinned dn_* fields. Only the common name is required. */
final readonly class Subject {
	private const array LIMITS = ['commonName' => 64, 'state' => 128, 'city' => 128, 'organization' => 64, 'organizationalUnit' => 64];

	public function __construct(public string $commonName, public string $country = '', public string $state = '', public string $city = '',
		public string $organization = '', public string $organizationalUnit = '') {}

	/** @param array<string,mixed> $values dn_* fields of a form, optionally prefixed (csr_dn_*) */
	public static function fromValues(array $values, string $prefix = ''): self {
		$get = static fn(string $name): string => trim((string)($values[$prefix . 'dn_' . $name] ?? ''));
		$subject = new self($get('commonname'), strtoupper($get('country')), $get('state'), $get('city'), $get('organization'), $get('organizationalunit'));
		$subject->validate($prefix);
		return $subject;
	}

	public function validate(string $prefix = ''): void {
		$names = ['commonName' => 'commonname', 'state' => 'state', 'city' => 'city', 'organization' => 'organization', 'organizationalUnit' => 'organizationalunit'];
		if ($this->commonName === '') {
			throw new InvalidField($prefix . 'dn_commonname', 'Enter a common name.');
		}
		foreach (self::LIMITS as $property => $max) {
			$value = $this->{$property};
			if (strlen($value) > $max || preg_match('/[\x00-\x1F\x7F]/', $value) === 1 || preg_match('//u', $value) !== 1) {
				throw new InvalidField($prefix . 'dn_' . $names[$property], 'Enter at most ' . $max . ' characters of plain text.');
			}
		}
		if ($this->country !== '' && preg_match('/\A[A-Z]{2}\z/', $this->country) !== 1) {
			throw new InvalidField($prefix . 'dn_country', 'Enter a two-letter country code, or leave it empty.');
		}
	}

	/** @return array<string,string> the names PHP's openssl_csr_new expects, empty parts left out */
	public function distinguishedName(): array {
		return array_filter(['countryName' => $this->country, 'stateOrProvinceName' => $this->state, 'localityName' => $this->city,
			'organizationName' => $this->organization, 'organizationalUnitName' => $this->organizationalUnit,
			'commonName' => $this->commonName], static fn(string $value): bool => $value !== '');
	}
}
