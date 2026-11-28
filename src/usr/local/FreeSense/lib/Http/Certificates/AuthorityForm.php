<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Authorities;

/** System > Certificates > Authorities: create, import, edit, export and delete certificate authorities. */
enum AuthorityForm: string implements SystemCommand {
	case Create = 'createCertificateAuthority';
	case Edit = 'editCertificateAuthority';
	case Remove = 'removeCertificateAuthority';
	case Export = 'exportCertificateAuthority';

	public const string PAGE = '/system/certificates/authorities';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Export => '/export',
		};
	}

	/** Every command, including an export that can carry the private key, needs the write grant. */
	public function permission(): ApiPermission {
		return ApiPermission::EditCertificateAuthorities;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = match ($this) {
			self::Export => ['id' => CertificateFields::reference('Certificate Authority'), 'part' => CertificateFields::choice('Export', ['cert', 'key'], true)],
			self::Remove => ['revision' => ['type' => 'revision', 'required' => true], 'id' => CertificateFields::reference('Certificate Authority')],
			self::Edit => ['revision' => ['type' => 'revision', 'required' => true], 'id' => CertificateFields::reference('Certificate Authority'),
				'descr' => CertificateFields::line('Descriptive name', 128, true), 'trust' => CertificateFields::flag('Trust Store'),
				'randomserial' => CertificateFields::flag('Randomize Serial'), 'serial' => self::serial(), 'key' => CertificateFields::pem('Certificate Private Key (optional)')],
			self::Create => ['revision' => ['type' => 'revision', 'required' => true],
				'method' => CertificateFields::choice('Method', Authorities::METHODS, true), 'descr' => CertificateFields::line('Descriptive name', 128, true),
				'trust' => CertificateFields::flag('Trust Store'), 'randomserial' => CertificateFields::flag('Randomize Serial'),
				'cert' => CertificateFields::pem('Certificate data'), 'key' => CertificateFields::pem('Certificate Private Key (optional)'), 'serial' => self::serial(),
				'caref' => CertificateFields::reference('Signing Certificate Authority', false), 'lifetime' => CertificateFields::days('Lifetime (days)', Authorities::MAX_DAYS)]
				+ CertificateFields::key() + CertificateFields::subject(),
		};
		return CertificateFields::schema($this->path(), $fields);
	}

	private static function serial(): array {
		return ['type' => 'integer', 'required' => false, 'min' => 1, 'max' => PHP_INT_MAX >> 1, 'label' => 'Next Certificate Serial'];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$command = CertificateCommand::standard();
		return $command->run($store, $values, $authorize, $this->schema()['fields'], fn(DOMDocument $doc, array $v): array => match ($this) {
			self::Create => ['refid' => $command->authorities->create($doc, $v, time())],
			self::Edit => $this->change(fn() => $command->authorities->update($doc, $v['id'], $v), $v['id']),
			self::Remove => $this->change(fn() => $command->authorities->delete($doc, $v['id']), $v['id']),
			self::Export => $command->authorities->export($doc, $v['id'], $v['part']),
		});
	}

	private function change(callable $operation, string $refid): array {
		$operation();
		return ['refid' => $refid];
	}
}
