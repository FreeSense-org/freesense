<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Individual credentials on the two System > REST API lists. Managed identities have their own lifecycle. */
final readonly class ApiKeyInventory {
	private const string CANDIDATES =
		'/freesense/restapi/apitoken[not(managed) and not(session) and count(username)=1 and not(username/@* or username/node()[not(self::text())]) and not(username=/freesense/system/user[managed]/name)]';
	public const int MAX_BULK = 50;
	public const array STATES = ['active','unavailable','revoked','expired'];
	private DOMXPath $path;
	private string $selection;

	/** @param array<string,array{time:int,ip:string}> $uses when and from where each key was last used */
	public function __construct(private DOMDocument $doc, private ApiIdentity $actor, private bool $all, private array $uses = []) {
		if (!$actor->allows($all ? ApiPermission::AllApiKeys : ApiPermission::OwnApiKeys)) {
			throw new DomainException('This key inventory is unavailable.');
		}
		$this->path = new DOMXPath($doc);
		$this->selection = self::CANDIDATES . ($all ? '' : '[username='.DOMXPath::quote($actor->username).']');
	}

	private function writable(): bool {
		return $this->actor->allows($this->all ? ApiPermission::RevokeApiKey : ApiPermission::RevokeOwnApiKeys);
	}

	private function approval(DOMElement $key, string $username): string {
		$ownerIds = $this->path->query('/freesense/system/user[name='.DOMXPath::quote($username).']/uid');
		$parts = ['individual-api-key-v1',$this->all ? 'all' : 'own',$this->actor->preferenceOwner,$this->doc->saveXML($key)];
		foreach ($ownerIds as $uid) $parts[] = $uid->textContent;
		return hash('sha256',implode("\0",$parts));
	}

	private function unique(string $id): bool {
		return $this->path->evaluate('count(/freesense/restapi/apitoken[id='.DOMXPath::quote($id).'])') === 1.0;
	}

	/** One key as an inventory row. The revision is the approval a later revoke or delete must present. */
	private function row(DOMElement $key, int $now, bool $writable): array {
		$owner = XmlFields::optionalText($key,'username') ?? '';
		$row = ApiKeyRecord::metadata($this->path,$this->actor,$key,$now);
		if ($row['state'] === 'active') {
			try {
				$local = LocalPrivileges::resolve($this->path,$owner,$now);
				if ($local === null) [$row['state'],$row['problem']] = ['unavailable','User missing or disabled'];
				elseif (!in_array('page-system-restapi-keys',$local->grants,true)) [$row['state'],$row['problem']] = ['unavailable','User has no REST API access'];
			} catch (InvalidArgumentException) {
				$row['state'] = 'unavailable';
			}
		} elseif ($row['state'] === 'unavailable') {
			try {
				if (LocalPrivileges::resolve($this->path,$owner,$now) === null) $row['problem'] = 'User missing or disabled';
			} catch (InvalidArgumentException) {
				$row['problem'] = 'User missing or disabled';
			}
		}
		$row['lastUsed'] = $row['id'] === null ? null : ($this->uses[$row['id']] ?? null);
		if ($this->all) $row['owner'] = preg_match('/\A[A-Za-z0-9_.@-]{1,32}\z/',$owner) ? $owner : null;
		$row['restricted'] = $this->path->evaluate('boolean(scopes[normalize-space()!=""])',$key);
		try {
			$description = trim(XmlFields::optionalText($key,'descr') ?? '');
		} catch (InvalidArgumentException) {
			$description = '';
		}
		// An imported description may hold a pasted credential: such text is never listed.
		$row['description'] = $description !== '' && strlen($description) <= 120 && preg_match('/\A\P{C}+\z/u',$description)
			&& !str_contains(strtolower($description),'fsk_') && !preg_match('/[A-Za-z0-9_-]{32,}/',$description) ? $description : null;
		$row['scopes'] = self::scopeLabels((string)$this->path->evaluate('string(scopes)',$key));
		if ($writable && $row['id'] !== null && $this->unique($row['id'])) {
			$row['revision'] = $this->approval($key,$owner);
		}
		return $row;
	}

	/** The scopes of a limited key as readable area names such as "Firewall aliases (write)"; unknown names are not listed. */
	private static function scopeLabels(string $scopes): array {
		$labels = [];
		foreach (preg_split('/\s+/',trim($scopes),-1,PREG_SPLIT_NO_EMPTY) ?: [] as $scope) {
			[$area,$mode] = array_pad(explode(':',$scope,2),2,'');
			if (isset(PersonalKeyIssuer::AREAS[$area]) && in_array($mode,['read','write'],true)) $labels[] = PersonalKeyIssuer::AREAS[$area].' ('.$mode.')';
		}
		return array_slice(array_values(array_unique($labels)),0,40);
	}

	private static function matches(array $row, string $search, string $state, string $access): bool {
		return ($state === '' || $row['state'] === $state) && ($access === '' || ($row['readonly'] ? 'ro' : 'rw') === $access)
			&& ($search === '' || str_contains(strtolower(implode(' ',[$row['id'] ?? '',$row['owner'] ?? '',$row['description'] ?? ''])),$search));
	}

	/**
	 * One page of keys. The optional query narrows the whole inventory before it is paged: `q` (key ID, owner or description),
	 * `state` (active, unavailable, revoked, expired) and `access` (ro or rw).
	 * @param array<string,string> $query
	 */
	public function read(int $page, int $now, array $query = []): array {
		if ($page < 1 || $page > 999999) throw new InvalidArgumentException('Invalid API key page.');
		$search = strtolower(trim($query['q'] ?? ''));
		$state = $query['state'] ?? '';
		$access = $query['access'] ?? '';
		if (($state !== '' && !in_array($state,self::STATES,true)) || !in_array($access,['','ro','rw'],true) || strlen($search) > 64) {
			throw new InvalidArgumentException('Invalid API key filter.');
		}
		$filtered = $search !== '' || $state !== '' || $access !== '';
		$keys = $this->path->query($this->selection);
		$limit = PersonalApiKeys::DISPLAY_LIMIT;
		$from = ($page-1)*$limit;
		$rows = [];
		$matched = 0;
		$writable = $this->writable();
		for ($i = 0; $i < $keys->length; $i++) {
			if (!$filtered && ($i < $from || $i >= $from+$limit)) continue;
			$row = $this->row($keys->item($i),$now,$writable);
			if ($filtered) {
				if (!self::matches($row,$search,$state,$access)) continue;
				$matched++;
				if ($matched <= $from || $matched > $from+$limit) continue;
			}
			$rows[] = $row;
		}
		// The pinned "Select unusable (n)" counts the keys of the whole list that no longer work.
		$unusable = 0;
		for ($i = 0; $i < $keys->length; $i++) {
			if ($this->row($keys->item($i),$now,false)['state'] !== 'active') $unusable++;
		}
		$result = ['page'=>$page,'pageSize'=>$limit,'total'=>$filtered ? $matched : $keys->length,'keys'=>$rows,'unusable'=>$unusable,
			'enabled'=>\FreeSense\System\RestApi\RestApiSettings::read($this->doc)->enabled];
		if (!$this->all && $this->actor->allows(ApiPermission::CreateOwnApiKey)) {
			$result['create'] = (new PersonalKeyIssuer($this->doc,$this->actor))->draft();
		}
		return $result;
	}

	/** The listed key with this ID whose approval matches. */
	private function locate(string $id, string $revision): DOMElement {
		$key = $this->path->query($this->selection.'[id='.DOMXPath::quote($id).']')->item(0);
		if (!TextFormat::ApiKeyId->accepts($id) || !$key || !$this->unique($id) || $this->path->evaluate('count(id)',$key) !== 1.0
			|| !hash_equals($this->approval($key,XmlFields::optionalText($key,'username') ?? ''),$revision)) {
			throw new DomainException('The selected key changed or is unavailable. Refresh its inventory.');
		}
		return $key;
	}

	/**
	 * Revoke keys together, or none. A key that is already revoked is skipped.
	 * @param list<array{id:string,revision:string}> $items
	 * @return array{revoked:int,current:bool}
	 */
	public function revokeMany(array $items, int $now): array {
		if (!$this->writable()) throw new DomainException('Revocation is unavailable.');
		$count = 0;
		$current = false;
		foreach ($this->locateAll($items) as [$id,$key]) {
			if ($this->path->evaluate('boolean(revoked)',$key)) continue;
			$key->appendChild($this->doc->createElement('revoked',(string)$now));
			$count++;
			$current = $current || $this->actor->usesKey($id);
		}
		if ($count === 0) throw new DomainException('No selected key can be revoked.');
		return ['revoked'=>$count,'current'=>$current];
	}

	/**
	 * Remove keys, revoked or not, together or not at all.
	 * @param list<array{id:string,revision:string}> $items
	 * @return array{deleted:int,current:bool}
	 */
	public function deleteMany(array $items): array {
		if (!$this->writable()) throw new DomainException('Deletion is unavailable.');
		$located = $this->locateAll($items);
		$current = false;
		foreach ($located as [$id,$key]) {
			$current = $current || $this->actor->usesKey($id);
			$key->remove();
		}
		return ['deleted'=>count($located),'current'=>$current];
	}

	/** @return list<array{string,DOMElement}> every item is located and approved before the caller changes any */
	private function locateAll(array $items): array {
		if ($items === [] || count($items) > self::MAX_BULK) throw new DomainException('Select 1 to '.self::MAX_BULK.' keys.');
		$located = [];
		$seen = [];
		foreach ($items as $item) {
			if (isset($seen[$item['id']])) throw new DomainException('A key is selected twice.');
			$seen[$item['id']] = true;
			$located[] = [$item['id'],$this->locate($item['id'],$item['revision'])];
		}
		return $located;
	}

	/** Called under the configuration writer lock after the exact credential was reauthenticated. */
	public function revoke(string $id, string $revision, int $now): array {
		if (!$this->writable()) throw new DomainException('Revocation is unavailable.');
		$key = $this->locate($id,$revision);
		if ($this->path->evaluate('boolean(revoked)',$key)) {
			throw new DomainException('The selected key changed or is unavailable. Refresh its inventory.');
		}
		$key->appendChild($this->doc->createElement('revoked',(string)$now));
		return ['revoked'=>$id,'current'=>$this->actor->usesKey($id)];
	}
}
