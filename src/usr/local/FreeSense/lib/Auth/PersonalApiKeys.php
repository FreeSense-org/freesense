<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DOMNodeList;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;

/** Public metadata for the requesting owner's personally managed credentials. */
final readonly class PersonalApiKeys {
	public const int DISPLAY_LIMIT = 20;
	private DOMXPath $path;
	private DOMNodeList $keys;

	public function __construct(private DOMDocument $doc, private ApiIdentity $identity) {
		if (!$identity->allows(ApiPermission::OwnApiKeys)) throw new DomainException('Personal API keys are unavailable.');
		$this->path = new DOMXPath($doc);
		$this->keys = $this->path->query('/freesense/restapi/apitoken[not(managed) and username='.DOMXPath::quote($identity->username).']');
	}

	public function revision(): string {
		$hash = hash_init('sha256');
		hash_update($hash,"personal-api-keys-v1\0".$this->identity->preferenceOwner."\0");
		foreach ($this->keys as $key) {
			if (XmlFields::optionalText($key,'username') !== $this->identity->username) throw new DomainException('Ambiguous key owner.');
			// A rotated verifier or changed scope must also invalidate the old approval.
			hash_update($hash,$this->doc->saveXML($key)."\0");
		}
		return hash_final($hash);
	}

	public function read(int $now): array {
		$revision = $this->revision();
		$rows = [];
		foreach ($this->keys as $key) {
			if (count($rows) === self::DISPLAY_LIMIT) break;
			$rows[] = ApiKeyRecord::metadata($this->path,$this->identity,$key,$now);
		}
		return ['revision'=>$revision,'total'=>$this->keys->length,'keys'=>$rows];
	}

	/** The caller has reauthenticated the requesting credential under the configuration writer lock. */
	public function revoke(string $revision): array {
		if (!$this->identity->allows(ApiPermission::RevokeOwnApiKeys)) throw new DomainException('This credential cannot revoke API keys.');
		if (!hash_equals($this->revision(),$revision)) throw new DomainException('Your API keys changed. Refresh before revoking them.');
		$count = $this->keys->length;
		foreach ($this->keys as $key) $key->remove();
		return ['revoked'=>$count];
	}
}
