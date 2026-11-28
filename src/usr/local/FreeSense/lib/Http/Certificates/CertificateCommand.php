<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\FormError;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Authorities;
use FreeSense\System\Certificates\Certificates;
use FreeSense\System\Certificates\CrlBuilder;
use FreeSense\System\Certificates\OpenSslOperations;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\Certificates\Renewal;
use FreeSense\System\Certificates\Revocations;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The one transaction every Certificates command runs in: authorize inside the configuration lock, refuse a stale revision,
 * run the operation and map its refusals to the public error envelope. Also builds the services the commands and pages share.
 */
final readonly class CertificateCommand {
	public function __construct(public Authorities $authorities, public Certificates $certificates, public Revocations $revocations, public Renewal $renewal) {}

	public static function standard(): self {
		$ssl = new OpenSslOperations();
		$authorities = new Authorities($ssl);
		return new self($authorities, new Certificates($ssl, $authorities), new Revocations(new CrlBuilder()), new Renewal($ssl, $authorities));
	}

	/**
	 * @param array<string,mixed> $values the validated command values
	 * @param array<string,array<string,mixed>> $registered the command's registered fields, to name the field of a refusal
	 * @param callable(DOMDocument,array<string,mixed>):array<string,mixed> $operation
	 * @return array<string,mixed>
	 */
	public function run(ConfigurationStore $store, array $values, callable $authorize, array $registered, callable $operation): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values, $operation): array {
				$authorize($doc);
				if (isset($values['revision']) && !hash_equals(PkiSection::revision($doc), $values['revision'])) {
					throw new FormError(409, 'revision_conflict', 'The certificates changed. Refresh before saving.');
				}
				$result = $operation($doc, $values);
				return $result + ['revision' => PkiSection::revision($doc)];
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $registered, 'Check the highlighted fields.');
		} catch (\RuntimeException $error) {
			if ($error instanceof FormError) {
				throw $error;
			}
			throw new FormError(500, 'openssl_failed', $error->getMessage());
		}
	}
}
