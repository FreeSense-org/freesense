<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Resolve a local API key, its currently enabled owner and its grant limits. */
namespace FreeSense\Auth;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

final readonly class ApiIdentity
{
	private function __construct(private array $grants, private array $scopes, private bool $readonly, private string $binding,
		public string $preferenceOwner, public string $username, public bool $localAccount, private bool $managed, public ?int $expires,
		private bool $delegated, public bool $session = false) {}

	/**
	 * Whether the credential is served at all. A browser session is the WebUI itself: as in the pinned release it needs neither
	 * the enable switch of System > REST API nor its allowed networks. Every other key is external API access and needs the switch.
	 */
	public function admitted(DOMDocument $document): bool
	{
		return $this->session || (new DOMXPath($document))->evaluate('boolean(/freesense/restapi/enable)');
	}

	public function credentialBinding(): string
	{
		return $this->binding;
	}

	public function childGrants(?LocalPrivileges $recipient): ?array {
		if ($recipient === null) return $this->delegated ? DelegatedKeyGrants::capture($this->grants) : null;
		return DelegatedKeyGrants::capture(array_intersect($this->grants,$recipient->grants));
	}

	/** The caller as the account service sees them. A scope-limited or delegated key never carries the owner's UID. */
	public function holder(?string $uid): \FreeSense\Auth\Accounts\PrivilegeHolder {
		return new \FreeSense\Auth\Accounts\PrivilegeHolder($this->username, $this->delegated || $this->scopes !== [] ? null : $uid, $this->grants);
	}

	public function isScopeLimited(): bool {
		return $this->scopes !== [];
	}

	/** The owner's own credential with nothing taken away: not scope-limited, not delegated, not read-only. */
	public function unrestricted(): bool {
		return !$this->delegated && $this->scopes === [] && !$this->readonly && !$this->managed;
	}

	public function usesKey(string $id): bool
	{
		return str_starts_with($this->binding,$id.'.');
	}

	public static function authenticate(DOMDocument $document, string $header, int $now): ?self
	{
		if (!preg_match('/^Bearer fsk_([0-9a-f]{12})_([a-zA-Z0-9_-]{43})$/iD', trim($header), $match)) {
			return null;
		}
		return self::resolve($document, $match[1], hash('sha256', $match[2]), null, $now);
	}

	/** Re-read the owner, expiry, revocation and grants for a previously authenticated private ticket. */
	public static function resume(DOMDocument $document, string $binding, int $now): ?self
	{
		if (!preg_match('/^([0-9a-fA-F]{12})\.[0-9a-f]{64}$/D', $binding, $match)) {
			return null;
		}
		return self::resolve($document, $match[1], null, $binding, $now);
	}

	private static function resolve(DOMDocument $document, string $id, ?string $verifier, ?string $binding, int $now): ?self
	{
		$path = new DOMXPath($document);
		// The key ID consists exclusively of the twelve hex digits validated above.
		$keys = $path->query("/freesense/restapi/apitoken[id='{$id}']");
		if ($keys->length !== 1 || $path->evaluate('count(/freesense/restapi)') !== 1.0) {
			return null;
		}
		$key = $keys->item(0);
		try {
			$stored = XmlFields::optionalText($key, 'hash') ?? '';
			$expires = XmlFields::optionalText($key, 'expires') ?? '';
			if (XmlFields::optionalText($key, 'id') !== $id || !preg_match('/^[a-f0-9]{64}$/D', $stored)
				|| $path->evaluate('boolean(revoked)', $key)
				|| ($expires !== '' && (!ctype_digit($expires) || (int)$expires <= $now))
				|| ($verifier !== null && !hash_equals($stored, $verifier))) {
				return null;
			}
			$username = XmlFields::optionalText($key, 'username') ?? '';
			// A restored XML verifier cannot revive a Fleet identity retired outside the configuration history.
			if (($username === 'fleet-controller' || XmlFields::optionalText($key, 'managed') === 'fleet-monitor-v1')
				&& !\FreeSense\Fleet\MonitorAccess::active($document, $id, $stored)) {
				return null;
			}
			$owner = LocalPrivileges::resolve($path, $username, $now);
			$remote = json_decode(XmlFields::optionalText($key, 'extgroups') ?? '[]', true);
			$names = is_array($remote) ? array_values(array_filter($remote, 'is_string')) : [];
			if ($path->evaluate('boolean(external)', $key)) {
				// A directory-only user: no local account may exist, and only the remote groups reported at sign-in count.
				$owner = LocalPrivileges::external($path, $username, $names);
			} elseif ($owner !== null && ($names !== [] || $path->evaluate('boolean(directoryauth)', $key))) {
				if (!$owner->allowsDirectoryPassword()) return null;
				$owner = $owner->withRemoteGroups($path, $names);
			}
			$ceiling = DelegatedKeyGrants::forOwner($key,$owner);
			$scope = trim(XmlFields::optionalText($key, 'scopes') ?? '');
		} catch (InvalidArgumentException) {
			return null;
		}
		if ($owner === null) {
			return null;
		}
		$subject = $owner->uid === null ? $username : $username . "\0" . $owner->uid;
		$current = $id . '.' . hash('sha256', "freesense-live\0" . $id . "\0" . $stored . "\0" . $subject);
		if ($binding !== null && !hash_equals($current, $binding)) {
			return null;
		}
		$readonly = $path->evaluate('boolean(readonly)', $key);
		$managed = $path->evaluate('boolean(managed)',$key) || $path->evaluate('boolean(/freesense/system/user[name='.DOMXPath::quote($username).']/managed)');
		// Only the sign-in service writes this marker, always with an absolute lifetime (SessionKeys).
		$session = $path->evaluate('boolean(session)', $key) && $expires !== '' && !$managed;
		$grants = $ceiling === null ? $owner->grants : array_values(array_intersect($owner->grants,$ceiling));
		$readonly = $readonly || ($ceiling !== null && in_array('user-config-readonly',$owner->grants,true));
		return new self($grants, $scope === '' ? [] : preg_split('/[\s,]+/', $scope), $readonly, $current,
			\FreeSense\Web\UserProfiles::owner($username, $owner->uid), $username, $owner->uid !== null, $managed, $expires === '' ? null : (int)$expires, $ceiling !== null, $session);
	}

	/** "REST API access": the privilege an external client needs. */
	public function mayUseApi(): bool
	{
		return in_array('page-system-restapi-keys', $this->grants, true);
	}

	/**
	 * Whether the credential is served at all. As in the pinned release, signing in to the WebUI needs no "REST API access": a browser
	 * session reaches exactly what its page privileges give. Every other key is external API access and needs the privilege.
	 */
	public function served(): bool
	{
		return $this->session || $this->mayUseApi();
	}

	/**
	 * The grants that decide what this credential reaches. The "REST API - area" privileges give API access without any GUI page
	 * (1.2 restapi/areas.inc), so a browser session never counts them: it gets the pages of its page privileges only.
	 * @return list<string>
	 */
	private function effective(): array
	{
		return $this->session ? array_values(array_filter($this->grants, static fn(string $grant): bool => !str_starts_with($grant, 'api-'))) : $this->grants;
	}

	public function allows(ApiPermission $permission): bool
	{
		// Securing the own sign-in needs no grant, also for a read-only account.
		if ($permission === ApiPermission::OwnTwoFactor) return $this->session && $this->localAccount && !$this->managed;
		if (in_array($permission,[ApiPermission::CreateOwnApiKey,ApiPermission::CreateAdminApiKey],true) && (!$this->localAccount || $this->managed)) return false;
		if ($this->managed && in_array($permission,[ApiPermission::OwnApiKeys,ApiPermission::RevokeOwnApiKeys,ApiPermission::AllApiKeys,ApiPermission::RevokeApiKey],true)) return false;
		// A key issued for another user is capped by the issuer's grants, so the issuer needs the access the key will need.
		if ($permission === ApiPermission::CreateAdminApiKey && !$this->mayUseApi()) return false;
		if ($permission === ApiPermission::FirewallRules || $permission === ApiPermission::EditRules) {
			return $this->ruleRoles($permission === ApiPermission::EditRules) !== [];
		}
		return $this->served() && $permission->permits($this->effective(), $this->scopes, $this->readonly);
	}

	/** Null grants the entire policy. A list grants ordinary transit rows on precisely those roles. */
	public function ruleRoles(bool $write): ?array
	{
		if (!$this->served()) {
			return [];
		}
		$permission = $write ? ApiPermission::EditRules : ApiPermission::FirewallRules;
		if ($permission->permits($this->effective(), $this->scopes, $this->readonly)) {
			// A page edit grant can coexist with a role-limited read view. Replacing that view
			// must preserve rows which the reader could not include in the submitted draft.
			if ($write) {
				$visible = $this->ruleRoles(false);
				if ($visible !== null && $visible !== []) {
					return $visible;
				}
			}
			return null;
		}
		// Reuse the global API's token scope and read-only checks for the per-role grant.
		$readonly = $this->readonly || in_array('user-config-readonly', $this->grants, true);
		if (!$permission->permits(['api-firewall-rules-write'], $this->scopes, $readonly)) {
			return [];
		}
		$roles = [];
		foreach ($this->effective() as $grant) {
			if (preg_match('/\Aapi-firewall-rules-([a-z0-9]+)-(read|write)\z/', $grant, $parts)
				&& (!$write || $parts[2] === 'write') && InterfaceBinding::validRole($parts[1])) {
				$roles[] = $parts[1];
			}
		}
		sort($roles, SORT_STRING);
		return array_values(array_unique($roles));
	}

	public function mayReadInterfaceStatus(string $page, string $scope): bool
	{
		return $page === 'status_interfaces.php' && $scope === 'status:read'
			&& $this->allows(ApiPermission::Interfaces);
	}

	/**
	 * Whether a strong grant (PrivilegeCatalog::STRONG) is stored for this user. The administrator marker and `page-all` never stand for it.
	 * A read-only account or credential does not hold it.
	 */
	public function holdsStrong(string $grant): bool
	{
		return isset(Accounts\PrivilegeCatalog::STRONG[$grant]) && $this->served() && !$this->readonly
			&& !in_array('user-config-readonly', $this->grants, true) && in_array($grant, $this->effective(), true);
	}

	public function allowsPackage(string $area, string $pageGrant, bool $write): bool
	{
		return $this->served() && ApiPermission::permitsArea($this->effective(), $this->scopes, $area, $pageGrant, $write, $this->readonly);
	}
}
