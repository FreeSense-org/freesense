<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\CrlBuilder;
use FreeSense\System\Certificates\Revocations;

/** System > Certificates > Revocation: create or import a list, revoke and reinstate certificates, export and delete. */
enum CrlForm: string implements SystemCommand {
	case Create = 'createCertificateRevocationList';
	case Edit = 'editCertificateRevocationList';
	case Remove = 'removeCertificateRevocationList';
	case Revoke = 'revokeCertificates';
	case Reinstate = 'reinstateCertificate';
	case Export = 'exportCertificateRevocationList';

	public const string PAGE = '/system/certificates/revocation';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Revoke => '/revoke', self::Reinstate => '/reinstate', self::Export => '/export',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditRevocation;
	}

	public function schema(?DOMDocument $document = null): array {
		$revision = ['revision' => ['type' => 'revision', 'required' => true]];
		$id = ['id' => CertificateFields::reference('Revocation list')];
		$list = ['descr' => CertificateFields::line('Descriptive name', 128, true), 'lifetime' => CertificateFields::days('Lifetime (Days)', Revocations::MAX_DAYS),
			'serial' => ['type' => 'integer', 'required' => false, 'min' => 1, 'max' => 2147483647, 'label' => 'Serial'], 'crltext' => CertificateFields::pem('CRL data')];
		$fields = match ($this) {
			self::Export => $id,
			self::Remove => $revision + $id,
			self::Edit => $revision + $id + $list,
			self::Create => $revision + ['caref' => CertificateFields::reference('Certificate Authority'),
				'method' => CertificateFields::choice('Method', Revocations::METHODS, true)] + $list,
			self::Revoke => $revision + $id + ['crlreason' => CertificateFields::choice('Reason', array_keys(CrlBuilder::REASONS), true),
				'certref' => ['type' => 'list', 'required' => false, 'minItems' => 0, 'maxItems' => 100, 'unique' => true, 'label' => 'Revoke Certificates',
					'items' => ['type' => 'string', 'minBytes' => 13, 'maxBytes' => 13]],
				'revokeserial' => CertificateFields::text('Revoke by Serial', 2048)],
			self::Reinstate => $revision + $id + ['serial' => CertificateFields::text('Serial', 48, true)],
		};
		return CertificateFields::schema($this->path(), $fields);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$command = CertificateCommand::standard();
		$lists = $command->revocations;
		return $command->run($store, $values, $authorize, $this->schema()['fields'], fn(DOMDocument $doc, array $v): array => match ($this) {
			self::Create => ['refid' => $lists->create($doc, $v, time())],
			self::Edit => $this->change(fn() => $lists->update($doc, $v['id'], $v, time()), $v['id']),
			self::Remove => $this->change(fn() => $lists->delete($doc, $v['id']), $v['id']),
			self::Revoke => ['refid' => $v['id'], 'added' => $lists->revoke($doc, $v['id'], $v['certref'] ?? [], $v['revokeserial'] ?? '', (int)$v['crlreason'], time())],
			self::Reinstate => $this->change(fn() => $lists->reinstate($doc, $v['id'], $v['serial'], time()), $v['id']),
			self::Export => $lists->export($doc, $v['id']),
		});
	}

	private function change(callable $operation, string $refid): array {
		$operation();
		return ['refid' => $refid];
	}
}
