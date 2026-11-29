<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** Issues an independently revocable personal credential for a verified local owner under the writer lock. */
final readonly class PersonalKeyIssuer {
	public const int MAX_KEYS = 20;
	public const int MAX_DAYS = 3650;
	// The intersection of pinned scope names and data areas already implemented by System.
	public const array AREAS = ['system'=>'System information','status'=>'Status','config'=>'Configuration history',
		'firewall.aliases'=>'Firewall aliases','firewall.rules'=>'Firewall rules','firewall.schedules'=>'Firewall schedules','firewall.shaper'=>'Traffic shaper','firewall.nat'=>'Firewall NAT',
		'routing'=>'Routing','services.dns'=>'DNS services','services.dhcp'=>'DHCP services','services.ddns'=>'Dynamic DNS','services.misc'=>'Other services','users'=>'Users and access',
		'system.settings'=>'System settings','logs'=>'System logs','diagnostics'=>'Diagnostics'];

	private string $username;
	private ?string $uid;
	private ?array $grantLimit;
	private bool $forceReadonly;
	private ?int $expires;

	public function __construct(private DOMDocument $doc, private ApiIdentity $actor,private ?int $recipientUid=null) {
		$permission = $recipientUid===null ? ApiPermission::CreateOwnApiKey : ApiPermission::CreateAdminApiKey;
		if (!$actor->allows($permission)) throw new DomainException('This credential cannot create an API key for this owner.');
		$account = $recipientUid===null ? null : (new KeyRecipients($doc,$actor))->selected($recipientUid,time());
		$this->username = $account['name'] ?? $actor->username;
		$this->grantLimit = $actor->childGrants($account['privileges'] ?? null);
		$this->uid = $this->grantLimit===null ? null : (string)(new DOMXPath($doc))->evaluate(
			'string(/freesense/system/user[name='.DOMXPath::quote($this->username).']/uid)');
		$this->forceReadonly = in_array('user-config-readonly',$account['privileges']->grants ?? [],true);
		$dates = array_filter([$actor->expires,$account['expires'] ?? null],is_int(...));
		$this->expires = $dates ? min($dates) : null;
	}

	public static function choices(?ApiIdentity $actor = null,?array $grants = null,bool $readonly=false): array {
		$choices = [];
		foreach (ApiPermission::cases() as $permission) {
			$area = $permission->scopeArea();
			if (!isset(self::AREAS[$area]) || ($actor !== null && !$actor->allows($permission))) continue;
			if ($grants !== null && !$permission->permits($grants,[],$readonly)) continue;
			$choices[$area.(str_ends_with($permission->value,':write') ? ':write' : ':read')] = true;
		}
		ksort($choices,SORT_STRING);
		return array_keys($choices);
	}

	public function draft(): array {
		$view = $this->prepare();
		if ($this->recipientUid===null) unset($view['choices'],$view['forceReadonly'],$view['recipientUid']);
		return $view;
	}

	private function prepare(): array {
		$path = new DOMXPath($this->doc);
		$keys = $path->query('/freesense/restapi/apitoken[username='.DOMXPath::quote($this->username).']');
		$choices = self::choices($this->actor,$this->grantLimit,$this->forceReadonly);
		$limits = [$this->actor->isScopeLimited(),$this->expires,$choices,$this->uid,$this->grantLimit,$this->forceReadonly];
		$hash = hash_init('sha256');
		hash_update($hash,"key-issue-v2\0".$this->actor->credentialBinding()."\0".$this->username."\0".($this->recipientUid===null?'own':'all')."\0"
			.json_encode($limits,JSON_THROW_ON_ERROR));
		foreach ($keys as $key) hash_update($hash,$this->doc->saveXML($key)."\0");
		$owner = preg_match('/\A[A-Za-z0-9_.@-]{1,32}\z/',$this->username) ? $this->username : 'Signed-in local account';
		return ['revision'=>hash_final($hash),'owner'=>$owner,'limited'=>$limits[0],'expires'=>$this->expires,'atLimit'=>$keys->length>=self::MAX_KEYS,
			'choices'=>$choices,'forceReadonly'=>$this->forceReadonly,'recipientUid'=>$this->recipientUid,
			'areas'=>array_intersect_key(self::AREAS,array_flip(array_map(static fn(string $choice):string=>explode(':',$choice,2)[0],$choices)))];
	}

	public function issue(array $values, int $now): array {
		$draft = $this->prepare();
		if (!hash_equals($draft['revision'],$values['revision'])) throw new DomainException('Your API keys or access changed. Refresh before creating a key.');
		if ($this->forceReadonly && !$values['readonly']) throw new InvalidField('readonly','This owner requires a read-only key.');
		if ($draft['atLimit']) throw new DomainException('This account already has 20 API keys, including revoked keys.');
		$description = trim($values['description']);
		if (!TextFormat::ApiKeyDescription->accepts($description)) {
			throw new InvalidField('description','Enter a short purpose for this key without including a credential.');
		}
		$mode = $values['scopeMode'];
		if (!in_array($mode,['full','limited'],true) || ($mode==='full' && $draft['limited'])) {
			throw new InvalidField('scopeMode','Choose scopes within this credential’s access.');
		}
		$scopes = $values['scopes'];
		if (($mode==='full') !== ($scopes===[]) || array_diff($scopes,$draft['choices'])) {
			throw new InvalidField('scopes','Choose one or more allowed scopes for a limited key.');
		}
		$days = $values['expiresDays'] ?? null;
		$expires = $days === null ? $draft['expires'] : $now+$days*86400;
		if (($days !== null && ($days<1 || $days>self::MAX_DAYS)) || ($draft['expires'] !== null && $expires>$draft['expires'])) {
			throw new InvalidField('expiresDays','Choose an expiry within the issuing credential’s lifetime.');
		}
		$path = new DOMXPath($this->doc);
		$api = $path->query('/freesense/restapi')->item(0);
		do {
			$id = bin2hex(random_bytes(6));
		} while ($path->evaluate('boolean(apitoken[id='.DOMXPath::quote($id).'])',$api));
		$suffix = rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
		$fields = ['username'=>$this->username,'id'=>$id,'hash'=>hash('sha256',$suffix),'descr'=>$description,'created'=>(string)$now];
		if ($this->uid !== null) $fields['owneruid']=$this->uid;
		if ($expires !== null) $fields['expires'] = (string)$expires;
		if ($values['readonly']) $fields['readonly'] = '';
		if ($mode === 'limited') $fields['scopes'] = implode(' ',$scopes);
		$key = $this->doc->createElement('apitoken');
		foreach ($fields as $field=>$value) {
			$element = $this->doc->createElement($field);
			$element->textContent = $value;
			$key->appendChild($element);
		}
		if ($this->grantLimit !== null) DelegatedKeyGrants::append($key,$this->grantLimit);
		$api->appendChild($key);
		return ['id'=>$id,'token'=>'fsk_'.$id.'_'.$suffix];
	}
}
