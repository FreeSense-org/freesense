<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\XmlEdit;
use FreeSense\Dns\ResolverCustomOptions;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/** The pinned "Custom options" of General Settings, with their own privilege (1.2 page-services-dnsresolver-custom). */
final readonly class ResolverCustomForm implements SystemCommand {
	public const string OPERATION = 'saveResolverCustom';

	public function path(): string {
		return '/api/v1/services/dns/custom';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditResolverCustom;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'customOptions' => ['type' => 'string', 'required' => true, 'maxBytes' => ResolverCustomOptions::MAX_BYTES, 'label' => 'Custom options'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function draft(DOMDocument $document): array {
		$text = ResolverSettings::fromDocument($document)->customOptions;
		return ['customOptions' => $text, 'revision' => hash('sha256', $text)];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				if (!hash_equals(self::draft($doc)['revision'], $values['revision'])) {
					throw new DomainException('The custom options changed. Refresh before saving.');
				}
				$text = str_replace("\r\n", "\n", $values['customOptions']);
				ResolverCustomOptions::lines($text);
				$section = ResolverSettings::section($doc) ?? $doc->documentElement->appendChild($doc->createElement('unbound'));
				(new XmlEdit($section))->text('custom_options', trim($text) === '' ? null : base64_encode($text));
				return self::draft($doc);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the custom options.', ['customOptions' => $error->getMessage()]);
		}
	}
}
