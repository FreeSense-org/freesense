<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Certificates;
use FreeSense\System\Certificates\KeySpec;

/** System > Certificates > Certificates: import, create, sign, complete, edit, export and delete certificates. */
enum CertificateForm: string implements SystemCommand {
	case Create = 'createCertificate';
	case Edit = 'editCertificate';
	case Complete = 'completeCertificateRequest';
	case Remove = 'removeCertificate';
	case Export = 'exportCertificate';

	public const string PAGE = '/system/certificates/certificates';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Complete => '/complete', self::Remove => '/remove',
			self::Export => '/export',
		};
	}

	/** Every command, including an export that can carry the private key, needs the write grant. */
	public function permission(): ApiPermission {
		return ApiPermission::EditCertificates;
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['revision' => ['type' => 'revision', 'required' => true]];
		$id = ['id' => CertificateFields::reference('Certificate')];
		$descr = ['descr' => CertificateFields::line('Descriptive name', 128, true)];
		$fields = match ($this) {
			self::Export => $id + ['part' => CertificateFields::choice('Export', ['cert', 'key', 'csr', 'p12'], true), 'exportpass' => CertificateFields::secret('Export Password')],
			self::Remove => $revision + $id,
			self::Complete => $revision + $id + ['descr' => CertificateFields::line('Descriptive name'), 'cert' => CertificateFields::pem('Final certificate data')],
			self::Edit => $revision + $id + $descr + ['autorenew' => CertificateFields::flag('Auto Renew'), 'cert' => CertificateFields::pem('Certificate data'),
				'key' => CertificateFields::pem('Private key data')],
			self::Create => $revision + ['method' => CertificateFields::choice('Method', Certificates::METHODS, true)] + $descr
				+ ['autorenew' => CertificateFields::flag('Auto Renew'), 'caref' => CertificateFields::reference('Certificate authority', false),
					'lifetime' => CertificateFields::days('Lifetime (days)', Certificates::MAX_DAYS), 'type' => CertificateFields::certificateType(),
					'altnames' => CertificateFields::altNames()]
				+ CertificateFields::key() + CertificateFields::subject() + CertificateFields::key('csr_') + CertificateFields::subject('csr_')
				+ ['catosignwith' => CertificateFields::reference('CA to sign with', false), 'csrtosign' => CertificateFields::reference('CSR to sign', false),
					'csrpaste' => CertificateFields::pem('CSR data'), 'keypaste' => CertificateFields::pem('Key data'),
					'csrsign_lifetime' => CertificateFields::days('Certificate Lifetime (days)', Certificates::MAX_DAYS),
					'csrsign_digest_alg' => CertificateFields::choice('Digest Algorithm', KeySpec::DIGESTS),
					'import_type' => CertificateFields::choice('Certificate Type', ['x509', 'pkcs12']), 'cert' => CertificateFields::pem('Certificate data'),
					'key' => CertificateFields::pem('Private key data'), 'pkcs12' => CertificateFields::text('PKCS #12 certificate', 262144),
					'pkcs12_pass' => CertificateFields::secret('PKCS #12 certificate password'), 'pkcs12_intermediate' => CertificateFields::flag('Intermediates')],
		};
		return CertificateFields::schema($this->path(), $fields);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$command = CertificateCommand::standard();
		$certificates = $command->certificates;
		return $command->run($store, $values, $authorize, $this->schema()['fields'], fn(DOMDocument $doc, array $v): array => match ($this) {
			self::Create => ['refid' => $certificates->create($doc, $v, time())],
			self::Edit => $this->change(fn() => $certificates->update($doc, $v['id'], $v), $v['id']),
			self::Complete => $this->change(fn() => $certificates->completeRequest($doc, $v['id'], $v), $v['id']),
			self::Remove => $this->change(fn() => $certificates->delete($doc, $v['id']), $v['id']),
			self::Export => $certificates->export($doc, $v['id'], $v['part'], $v['exportpass'] ?? ''),
		});
	}

	private function change(callable $operation, string $refid): array {
		$operation();
		return ['refid' => $refid];
	}
}
