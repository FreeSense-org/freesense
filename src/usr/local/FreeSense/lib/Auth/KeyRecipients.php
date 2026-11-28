<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/** The administrative selector returns only eligible named local accounts, identified by current UID. */
final readonly class KeyRecipients {
	private DOMXPath $path;
	public function __construct(DOMDocument $doc, ApiIdentity $actor) {
		if (!$actor->allows(ApiPermission::CreateAdminApiKey)) throw new DomainException('Key owner selection is unavailable.');
		$this->path = new DOMXPath($doc);
	}

	private function account(DOMElement $user,int $now): ?array {
		try {
			$name = XmlFields::optionalText($user,'name') ?? '';
			if (!preg_match('/\A[A-Za-z0-9_.@-]{1,32}\z/',$name) || in_array($name,['fleet-controller','freesense-console-status'],true)
				|| $this->path->evaluate('boolean(managed)',$user)) return null;
			$local = LocalPrivileges::resolve($this->path,$name,$now);
			if ($local?->uid === null || !in_array('page-system-restapi-keys',$local->grants,true)) return null;
			$date = XmlFields::optionalText($user,'expires') ?? '';
			return ['name'=>$name,'uid'=>(int)$local->uid,'privileges'=>$local,'expires'=>$date==='' ? null : strtotime($date)];
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	public function selected(int $uid,int $now): array {
		$users = $this->path->query('/freesense/system/user[uid='.DOMXPath::quote((string)$uid).']');
		$account = $users->length===1 ? $this->account($users->item(0),$now) : null;
		if ($account === null || $account['uid']!==$uid) throw new DomainException('The selected key owner changed or is unavailable.');
		return $account;
	}

	public function search(string $search,int $now): array {
		if (!preg_match('/\A[A-Za-z0-9_.@-]{0,32}\z/',$search)) throw new InvalidArgumentException('Invalid key owner search.');
		$possible = [];
		$users='/freesense/system/user[not(managed) and not(disabled) and uid and count(name)=1]';
		// Narrow the search before resolving effective local group grants for each matching name.
		$grant='page-system-restapi-keys';
		$groups='/freesense/system/group[priv='.DOMXPath::quote($grant).']';
		if (!$this->path->evaluate('boolean('.$groups.'[name="all"])')) {
			$users.='[priv='.DOMXPath::quote($grant).' or uid='.$groups.'/member]';
		}
		foreach ($this->path->query($users) as $user) {
			try { $name = XmlFields::optionalText($user,'name') ?? ''; }
			catch (InvalidArgumentException) { continue; }
			if (stripos($name,$search)!==false) $possible[$name]=$user;
		}
		uksort($possible,'strnatcasecmp');
		$owners=[];
		foreach ($possible as $user) {
			$account = $this->account($user,$now);
			if ($account===null) continue;
			if (count($owners)===20) return ['owners'=>$owners,'more'=>true];
			$owners[] = ['uid'=>$account['uid'],'name'=>$account['name']];
		}
		return ['owners'=>$owners,'more'=>false];
	}
}
