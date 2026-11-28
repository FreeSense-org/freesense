<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Web;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\XmlFields;
use FreeSense\Http\ScalarInput;
use FreeSense\Validation\InvalidField;

/** Read and update the authenticated owner's display fields without replacing its user entry. */
final readonly class AccountProfile {
	public const array FIELDS = [
		'name'=>['type'=>'string','maxBytes'=>256,'maxChars'=>64,'format'=>'printableLine','required'=>false,'label'=>'Display name'],
		'email'=>['type'=>'string','maxBytes'=>254,'format'=>'emailOrEmpty','required'=>false,'label'=>'Email'],
	];
	private DOMElement $user;

	public function __construct(DOMDocument $document, private ApiIdentity $identity) {
		$users = (new DOMXPath($document))->query('/freesense/system/user[name='.DOMXPath::quote($identity->username).']');
		if ($users->length !== 1) throw new \DomainException('The account is unavailable.');
		$this->user = $users->item(0);
	}

	public static function accountLabel(string $username): string {
		return preg_match('/\A[A-Za-z0-9_.@-]{1,64}\z/', $username) && !str_contains(strtolower($username),'fsk_')
			? $username : '(local account)';
	}

	public function badge(): array {
		try {
			$display = XmlFields::optionalText($this->user,'descr') ?? '';
		} catch (\InvalidArgumentException) {
			$display = '';
		}
		return $this->avatar($display);
	}

	private function avatar(string $display): array {
		$name = self::accountLabel($this->identity->username);
		$source = preg_match('/\A[^\p{Cc}\p{Cf}]{1,64}\z/u',$display) ? trim($display) : '';
		$words = preg_split('/\s+/u', $source === '' ? $name : $source, 3, PREG_SPLIT_NO_EMPTY);
		$initials = '';
		foreach (array_slice($words,0,2) as $word) {
			if (preg_match('/\A[\pL\pN]/u',$word,$first)) $initials .= $first[0];
		}
		return ['username'=>$name,'initials'=>$initials];
	}

	public function read(): array {
		$display = XmlFields::optionalText($this->user,'descr') ?? '';
		$profile = $this->avatar($display) + ['local'=>$this->identity->localAccount,'name'=>$display,
			'email'=>XmlFields::optionalText($this->user,'email') ?? ''];
		return ['revision'=>hash('sha256',json_encode(['profile',$this->identity->preferenceOwner,$profile],JSON_THROW_ON_ERROR))] + $profile + $this->placement();
	}

	/** Where the account lives, for the Account page header: host name, FQDN and the local groups it belongs to. */
	private function placement(): array {
		$path = new DOMXPath($this->user->ownerDocument);
		$text = static function (string $query) use ($path): string {
			$node = $path->query($query)->item(0);
			return $node === null ? '' : trim($node->textContent);
		};
		$hostname = $text('/freesense/system/hostname');
		$domain = $text('/freesense/system/domain');
		$groups = [];
		$uid = XmlFields::optionalText($this->user,'uid') ?? '';
		if ($uid !== '') {
			foreach ($path->query('/freesense/system/group[member='.DOMXPath::quote($uid).']/name') as $name) $groups[] = trim($name->textContent);
		}
		sort($groups);
		return ['hostname'=>$hostname,'fqdn'=>$hostname !== '' && $domain !== '' ? $hostname.'.'.$domain : $hostname,'groups'=>$groups];
	}

	/** Called after reauthenticating this owner inside ConfigurationStore::editDocument. */
	public function change(string $revision, array $changes): array {
		if (!$this->identity->localAccount) throw new \DomainException('The profile of a user from an authentication server is managed on that server.');
		$current = $this->read();
		if (!hash_equals($current['revision'],$revision)) throw new \DomainException('Your profile changed. Refresh before saving.');
		if (array_diff_key($changes,self::FIELDS)) throw new \InvalidArgumentException('Unknown profile field.');
		foreach ($changes as $name=>$value) {
			try {
				$normalized = ScalarInput::normalize($value,self::FIELDS[$name],false);
			} catch (\InvalidArgumentException $error) {
				throw new InvalidField($name,$error->getMessage());
			}
			$changes[$name] = $name === 'name' ? trim($normalized) : $normalized;
		}
		foreach ($changes as $name=>$value) {
			if ($value === $current[$name]) continue;
			$tag = $name === 'name' ? 'descr' : 'email';
			$node = (new DOMXPath($this->user->ownerDocument))->query($tag,$this->user)->item(0);
			if ($tag === 'email' && $value === '') {
				$node?->remove();
			} else {
				$node ??= $this->user->appendChild($this->user->ownerDocument->createElement($tag));
				$node->textContent = $value;
			}
		}
		return $this->read();
	}
}
