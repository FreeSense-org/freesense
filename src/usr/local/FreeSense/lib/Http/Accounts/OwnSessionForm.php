<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\OwnSessions;
use FreeSense\Auth\SessionKeys;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\TextFormat;

/** Account > Security: sign one of the user's own browser sessions out. */
final readonly class OwnSessionForm implements SystemCommand {
	public const string PATH = '/api/v1/me/sessions';
	public const string OPERATION = 'signOutOwnSession';

	public function path(): string { return self::PATH . '/sign-out'; }
	public function permission(): ApiPermission { return ApiPermission::RevokeOwnApiKeys; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => [
			'id' => ['type' => 'string', 'format' => TextFormat::ApiKeyId->value, 'maxBytes' => 12, 'required' => true],
			'revision' => ['type' => 'revision', 'required' => true],
			'confirmation' => ['type' => 'enum', 'choices' => ['sign-out'], 'required' => true],
		]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($store, $values, $authorize): array {
				$owner = $authorize($doc);
				if (($values['confirmation'] ?? null) !== 'sign-out') throw new FormError(422, 'confirmation', 'Confirm signing this session out.');
				$sessions = new SessionKeys($store->directory, SessionKeys::LIFETIME, WebGuiAuthSettings::read($doc)->idleSeconds());
				return (new OwnSessions($doc, $owner, $sessions))->signOut($values['id'], $values['revision'], time());
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}
}
