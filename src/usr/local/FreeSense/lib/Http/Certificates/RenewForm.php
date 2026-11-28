<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Certificates;

use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Certificates\Renewal;

/** System > Certificates > Renew: renew or reissue one authority or certificate. */
enum RenewForm: string implements SystemCommand {
	case Renew = 'renewCertificate';

	public const string PAGE = '/system/certificates/renew';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . '/run';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditCertificateRenewal;
	}

	public function schema(?DOMDocument $document = null): array {
		return CertificateFields::schema($this->path(), ['revision' => ['type' => 'revision', 'required' => true],
			'type' => CertificateFields::choice('Type', Renewal::TYPES, true), 'refid' => CertificateFields::reference('Entry'),
			'reusekey' => CertificateFields::flag('Reuse Key'), 'reuseserial' => CertificateFields::flag('Reuse Serial'),
			'strictsecurity' => CertificateFields::flag('Strict Security')]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$command = CertificateCommand::standard();
		return $command->run($store, $values, $authorize, $this->schema()['fields'], fn(DOMDocument $doc, array $v): array => [
			'refid' => $v['refid'],
			'serial' => $command->renewal->renew($doc, $v['type'], $v['refid'], !empty($v['reusekey']), !empty($v['reuseserial']), !empty($v['strictsecurity']), time())]);
	}
}
