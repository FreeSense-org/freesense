<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\DhcpRegistration;
use InvalidArgumentException;

/** The DHCP Settings grant owns the default for early DNS registration. */
final class DhcpRegistrationForm implements SystemCommand {
	public const string PAGE = '/services/dhcp/settings';
	public const string PATH = '/api/v1/services/dhcp/registration';

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditDhcpRegistration; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>[
			'revision'=>['type'=>'revision','required'=>true],
			'enabled'=>['type'=>'boolean','required'=>true,'label'=>'Enable early DNS registration'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($values,$authorize): array {
				$authorize($doc);
				return DhcpRegistration::replace($doc, $values['revision'], $values['enabled']);
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new FormError(422,'invalid_fields','Check the effective reservation hostnames and domains.');
		}
	}
}
