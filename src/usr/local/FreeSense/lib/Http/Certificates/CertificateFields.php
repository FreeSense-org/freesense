<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\FormInput;
use FreeSense\System\Certificates\AltName;
use FreeSense\System\Certificates\KeySpec;
use FreeSense\System\Certificates\OpenSslOperations;

/** Field descriptors the four Certificates forms share, so the browser and the server validate the same bounds. */
final class CertificateFields {
	public const int PEM_BYTES = 65536;

	public static function text(string $label, int $max, bool $required = false): array {
		return ['type' => 'string', 'required' => $required, 'maxBytes' => $max, 'label' => $label];
	}

	public static function line(string $label, int $max = 128, bool $required = false): array {
		return ['type' => 'string', 'required' => $required, 'maxBytes' => $max, 'format' => 'printableLine', 'label' => $label];
	}

	public static function pem(string $label): array {
		return self::text($label, self::PEM_BYTES);
	}

	public static function secret(string $label, int $max = 256): array {
		return ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'sensitive' => true, 'label' => $label];
	}

	public static function choice(string $label, array $choices, bool $required = false): array {
		return ['type' => 'enum', 'required' => $required, 'choices' => array_values(array_map('strval', $choices)), 'label' => $label];
	}

	public static function flag(string $label): array {
		return ['type' => 'boolean', 'required' => false, 'label' => $label];
	}

	public static function days(string $label, int $max): array {
		return ['type' => 'integer', 'required' => false, 'min' => 1, 'max' => $max, 'label' => $label];
	}

	public static function reference(string $label, bool $required = true): array {
		return ['type' => 'string', 'required' => $required, 'maxBytes' => 13, 'minBytes' => $required ? 13 : 0, 'label' => $label];
	}

	/** Key type, length, curve and digest, with an optional field-name prefix (the signing request block uses `csr_`). */
	public static function key(string $prefix = '', string $digestName = 'digest_alg'): array {
		return [$prefix . 'keytype' => self::choice('Key type', KeySpec::TYPES),
			$prefix . 'keylen' => self::choice('Key length', KeySpec::RSA_BITS),
			$prefix . 'ecname' => self::choice('Elliptic Curve Name', KeySpec::CURVES),
			($prefix === '' ? $digestName : $prefix . 'digest_alg') => self::choice('Digest Algorithm', KeySpec::DIGESTS)];
	}

	/** The pinned distinguished name fields, with an optional prefix. */
	public static function subject(string $prefix = ''): array {
		return [$prefix . 'dn_commonname' => self::line('Common Name', 64), $prefix . 'dn_country' => self::text('Country Code', 2),
			$prefix . 'dn_state' => self::line('State or Province', 128), $prefix . 'dn_city' => self::line('City', 128),
			$prefix . 'dn_organization' => self::line('Organization', 64), $prefix . 'dn_organizationalunit' => self::line('Organizational Unit', 64)];
	}

	public static function altNames(): array {
		return ['type' => 'list', 'required' => false, 'minItems' => 0, 'maxItems' => 20, 'label' => 'Alternative Names', 'items' => ['type' => 'record', 'fields' => [
			'type' => ['type' => 'enum', 'required' => true, 'choices' => AltName::TYPES, 'label' => 'Type'],
			'value' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 253, 'format' => 'printableLine', 'label' => 'Value']]]];
	}

	public static function certificateType(): array {
		return self::choice('Certificate Type', OpenSslOperations::TYPES);
	}

	/** The schema envelope: JSON body, PUT, request budget. */
	public static function schema(string $path, array $fields): array {
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $path, 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** The choices the pages offer, read once by every page. */
	public static function options(): array {
		return ['keyTypes' => KeySpec::TYPES, 'keyLengths' => array_map('strval', KeySpec::RSA_BITS), 'curves' => KeySpec::CURVES, 'digests' => KeySpec::DIGESTS,
			'certificateTypes' => OpenSslOperations::TYPES, 'altNameTypes' => AltName::TYPES];
	}
}
