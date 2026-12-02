<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Auth\Accounts\AccountDocument;
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\PrivilegeHolder;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use InvalidArgumentException;
use RuntimeException;

/** Fleet may create an unprivileged user or update its own unchanged record. A name match never grants ownership. */
final class NodeUsers {
	public static function consent(NodeFiles $files, DOMDocument $doc, bool $enabled): void {
		$path = $files->directory . '/users-consent';
		if (!$enabled) { $files->remove($path); return; }
		$binding = $files->managedBinding($doc) ?? throw new InvalidArgumentException('Local account synchronization requires managed enrollment.');
		PrivateFile::replace($path,$binding);
	}

	public static function enabled(NodeFiles $files, DOMDocument $doc): bool {
		$consent = $files->read($files->directory . '/users-consent');
		$binding = $files->managedBinding($doc);
		return $binding !== null && $consent !== null && hash_equals($binding,$consent);
	}

	public static function consentRevision(NodeFiles $files, DOMDocument $doc): string {
		return hash('sha256',($files->managedBinding($doc) ?? '') . (self::enabled($files,$doc) ? '.1' : '.0'));
	}

	public static function name(mixed $value): string {
		if (!is_string($value) || !preg_match('/\Afleet-user-[a-z][a-z0-9-]{0,20}\z/',$value)) throw new InvalidArgumentException('Use fleet-user- followed by up to 21 lowercase letters, digits or hyphens, beginning with a letter.');
		return $value;
	}

	private static function owner(DOMDocument $doc, string $name): ?DOMElement {
		$xp = new DOMXPath($doc);
		$owners = $xp->query('/freesense/fleetaccounts/account[@name=' . DOMXPath::quote($name) . ']');
		if ($xp->query('/freesense/fleetaccounts')->length > 1 || $owners->length > 1) throw new DomainException('The local ownership record is ambiguous.');
		return $owners->item(0);
	}

	public static function release(DOMDocument $doc, ?string $name = null): void {
		if ($name === null) {
			foreach (iterator_to_array((new DOMXPath($doc))->query('/freesense/fleetaccounts')) as $root) $root->remove();
		} else self::owner($doc,self::name($name))?->remove();
	}

	private static function inspect(DOMDocument $doc, string $node, string $name): array {
		$name = self::name($name);
		$xp = new DOMXPath($doc);
		$accounts = new AccountDocument($doc);
		$snapshot = $accounts->snapshot();
		$owner = self::owner($doc,$name);
		$rows = array_filter($snapshot->users,static fn(array $u): bool => strcasecmp($u['name'],$name) === 0);
		$account = $accounts->user($name);
		$member = MonitorAccess::membership($doc);
		if ($member === null || $member['public']['role'] !== 'managed' || $member['public']['node'] !== $node) throw new DomainException('The local enrollment changed.');
		$all = $snapshot->group('all');
		$unsafe = $all === null || $all['gid'] !== '1998' || $all['priv'] !== [] || $xp->query('/freesense/system/group[name="all"]')->length !== 1
			|| (string)$xp->evaluate('string(/freesense/hasync/username)') === $name;
		$tokens = $xp->query('/freesense/restapi/apitoken[username=' . DOMXPath::quote($name) . ($account === null ? ']' : ' and not(session)]'));
		$unsafe = $unsafe || $tokens->length > 0;
		$element = $xp->query('/freesense/system/user[name=' . DOMXPath::quote($name) . ']')->item(0);
		$digest = hash('sha256',$element === null ? '' : $doc->saveXML($element));
		$state = 'conflict';
		if ($owner === null && $xp->query('/freesense/fleetaccounts/account')->length >= 128) $unsafe = true;
		if (!$unsafe && $owner === null && !$rows && $account === null && !(new AccountOs())->reserved($name)) $state = 'available';
		elseif (!$unsafe && $owner !== null && count($rows) === 1 && $account !== null && $account['scope'] === 'user'
			&& ctype_digit($account['uid']) && (int)$account['uid'] >= 2000 && $xp->query('/freesense/system/user[uid=' . DOMXPath::quote($account['uid']) . ']')->length === 1
			&& $account['priv'] === [] && $account['keys'] === '' && $account['certs'] === [] && $account['ipsecpsk'] === ''
			&& $snapshot->groupsOf($account['uid']) === ['all'] && $owner->getAttribute('node') === $node
			&& $owner->getAttribute('credential') === $member['id'] && $owner->getAttribute('uid') === $account['uid'] && hash_equals($owner->getAttribute('digest'),$digest)) $state = 'owned';
		$revision = hash('sha256',json_encode([$node,$member['id'],$name,$state,$accounts->revision(),$owner === null ? null : $doc->saveXML($owner),$digest],JSON_THROW_ON_ERROR));
		return ['node'=>$node,'name'=>$name,'state'=>$state,'revision'=>$revision,'description'=>$state === 'owned' ? $account['descr'] : null,
			'disabled'=>$state === 'owned' ? $account['disabled'] : null];
	}

	public static function preview(DOMDocument $doc, string $node, array $body): array {
		if (array_keys($body) !== ['name']) throw new InvalidArgumentException('Preview one Fleet account name.');
		return self::inspect($doc,$node,self::name($body['name']));
	}

	/** Authorize again while AccountService holds its lock, immediately before native reconciliation. */
	public static function apply(ConfigurationStore $store, Closure $authorize, #[\SensitiveParameter] array $body, ?AccountService $service = null): array {
		$name = self::name($body['name'] ?? null);
		if (array_diff(array_keys($body),['name','revision','description','disabled','password']) || !is_string($body['revision'] ?? null)
			|| !preg_match('/\A[a-f0-9]{64}\z/',$body['revision']) || !is_bool($body['disabled'] ?? null) || !is_string($body['description'] ?? null)
			|| !preg_match('/\A[\x20-\x7e]{0,100}\z/',$body['description']) || !is_string($body['password'] ?? '')) throw new InvalidArgumentException('Invalid Fleet account request.');
		$check = static function (DOMDocument $doc) use ($name,$authorize,$body): array {
			$node = $authorize($doc);
			$view = self::inspect($doc,$node,$name);
			if ($view['state'] === 'conflict' || !hash_equals($view['revision'],$body['revision'])) throw new DomainException('Review the current local account ownership.');
			return [$node,$view['state'],(new AccountDocument($doc))->revision()];
		};
		[$node,$state,$revision] = $store->withLockedDocument($check);
		$password = $body['password'] ?? '';
		if (($state === 'available') !== ($password !== '')) throw new InvalidArgumentException('Supply an initial password only when creating an account.');
		$outcome = null;
		$record = static function (DOMDocument $doc,string $uid) use ($name,$node,&$outcome): void {
			$xp = new DOMXPath($doc);
			$root = $xp->query('/freesense/fleetaccounts')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('fleetaccounts'));
			$receipt = self::owner($doc,$name) ?? $root->appendChild($doc->createElement('account'));
			$user = $xp->query('/freesense/system/user[name=' . DOMXPath::quote($name) . ']')->item(0);
			$member = MonitorAccess::membership($doc);
			foreach (['name'=>$name,'uid'=>$uid,'node'=>$node,'credential'=>$member['id'],'digest'=>hash('sha256',$doc->saveXML($user))] as $key=>$value) $receipt->setAttribute($key,$value);
			$outcome = self::inspect($doc,$node,$name);
			if ($outcome['state'] !== 'owned') throw new DomainException('The resulting account is outside the approved scope.');
		};
		$service ??= new AccountService($store,new AccountOs());
		$service->saveUser(new PrivilegeHolder('fleet-controller',null,[AccountService::USERS]),['revision'=>$revision,'name'=>$name,
			'existing'=>$state === 'owned' ? $name : '', 'descr'=>$body['description'],'disabled'=>$body['disabled'],'groups'=>[],
			'password'=>$password,'passwordConfirm'=>$password],$check,$record);
		return $outcome ?? throw new RuntimeException('The Fleet account receipt was not committed.');
	}
}
