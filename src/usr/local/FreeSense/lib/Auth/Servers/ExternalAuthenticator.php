<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use Closure;
use DOMDocument;

/**
 * Sign-in against a configured LDAP or RADIUS server, and the Test action of the Authentication Servers page. A server that
 * cannot be reached or answers badly counts as a refusal (the caller then tries the Local Database, as the pinned sign-in does);
 * the reason goes to the log without a user name, password or secret. With a cache and a refresh time (User Manager > Settings
 * "Auth Refresh Time") a fresh accepted answer supplies the groups and a fresh "unavailable" answer skips the server; see
 * {@see ExternalAuthCache}. The password is proved against the server on every sign-in that asks it.
 */
final readonly class ExternalAuthenticator {
	/** @param ?Closure(string):void $log */
	public function __construct(private CaRefids $authorities, private LdapClient $ldap, private RadiusClient $radius,
		private string $nasIdentifier = 'webConfigurator', private ?Closure $log = null, private ?ExternalAuthCache $cache = null) {}

	public static function standard(?Closure $log = null, ?ExternalAuthCache $cache = null): self {
		return new self(new ConfiguredCaRefids(), new LdapClient(new NativeLdapTransport()), new RadiusClient(new UdpRadiusTransport()),
			'webConfigurator-' . (gethostname() ?: 'firewall'), $log, $cache);
	}

	/**
	 * @param int $refreshSeconds how long an answer is reused (0: never); $now is the time the answer counts from
	 * @param ?Closure(string,string):void $onChallenge called with the State and the prompt when a RADIUS server answers with an
	 *        Access-Challenge; the caller keeps the State and tells the user (it may throw). Without it a challenge is a refusal.
	 * @param ?string $state the State of an earlier challenge: then `$password` is the user's answer to it
	 * @return list<string>|null the group names the server reports when the password is right, otherwise null
	 */
	public function authenticate(DOMDocument $document, AuthServer $server, string $username, string $password, int $refreshSeconds = 0, int $now = 0,
		?Closure $onChallenge = null, ?string $state = null): ?array {
		$cache = $refreshSeconds > 0 && $state === null ? $this->cache : null;
		if ($cache?->unavailable($server, $username, $refreshSeconds, $now)) {
			return null;
		}
		$cached = $cache?->groups($server, $username, $refreshSeconds, $now);
		try {
			if ($server->type() === 'ldap') {
				$identity = $this->ldap->authenticate($server, $this->caPem($document, $server), $username, $password, $cached === null);
				$groups = $identity === null ? null : ($cached ?? $identity->groups);
			} else {
				$reply = $this->radius->authenticate($server, $username, $password, $this->nas($document, $server), $state);
				if ($reply->challenge !== null && $onChallenge !== null) $onChallenge($reply->challenge['state'], $reply->challenge['prompt']);
				$groups = $reply->accepted ? $reply->groups() : null;
			}
		} catch (LdapFailure | RadiusFailure $failure) {
			if ($this->log !== null) ($this->log)('webConfigurator: ' . strtoupper($server->type()) . ' authentication error: ' . $failure->getMessage());
			$this->note($cache, $server, $username, ExternalAuthCache::UNAVAILABLE, [], $refreshSeconds, $now);
			return null;
		}
		if ($groups !== null && $cached === null) {
			// A reused answer keeps its time, so the groups are read again once the refresh time has passed.
			$this->note($cache, $server, $username, ExternalAuthCache::ACCEPTED, $groups, $refreshSeconds, $now);
		}
		return $groups;
	}

	/**
	 * A RADIUS check that also returns the reply attributes (the OpenVPN server applies Framed-IP and Cisco-AVPair). $extraNas adds
	 * NAS-Port, NAS-Port-Type and Calling-Station-Id (`port`, `port_type`, `calling_station`). Null when refused or unreachable.
	 * @param array<string,string> $extraNas
	 */
	public function radiusReply(DOMDocument $document, AuthServer $server, string $username, string $password, array $extraNas = []): ?RadiusReply {
		try {
			$reply = $this->radius->authenticate($server, $username, $password, $this->nas($document, $server) + $extraNas);
		} catch (RadiusFailure $failure) {
			if ($this->log !== null) ($this->log)('RADIUS authentication error: ' . $failure->getMessage());
			return null;
		}
		return $reply->accepted ? $reply : null;
	}

	/** The cache is an optimisation: a cache that cannot be written never changes a sign-in. */
	private function note(?ExternalAuthCache $cache, AuthServer $server, string $username, string $verdict, array $groups, int $ttl, int $now): void {
		try {
			$cache?->remember($server, $username, $verdict, $groups, $ttl, $now);
		} catch (\RuntimeException) {
		}
	}

	/**
	 * The Test action: connection, bind and containers for LDAP, a signed answer for RADIUS; with a user name also that user's check.
	 * @return array{steps:list<array{step:string,ok:bool,detail:string}>,containers:list<string>,groups:list<string>}
	 */
	public function test(DOMDocument $document, AuthServer $server, string $username = '', string $password = ''): array {
		$steps = [];
		$containers = [];
		$groups = [];
		if ($server->type() === 'ldap') {
			$report = $this->ldap->check($server, $this->caPem($document, $server));
			$steps = $report['steps'];
			$containers = $report['containers'];
			$reached = count($steps) >= 2 && $steps[0]['ok'] && $steps[1]['ok'];
			if ($reached && $username !== '') {
				try {
					$identity = $this->ldap->authenticate($server, $this->caPem($document, $server), $username, $password);
					$steps[] = ['step' => 'user', 'ok' => $identity !== null, 'detail' => $identity === null ? 'The user was not found or the password is wrong.' : ''];
					$groups = $identity?->groups ?? [];
				} catch (LdapFailure $failure) {
					$steps[] = ['step' => 'user', 'ok' => false, 'detail' => $failure->getMessage()];
				}
			}
			return ['steps' => $steps, 'containers' => $containers, 'groups' => $groups];
		}
		try {
			$reply = $this->radius->authenticate($server, $username, $password, $this->nas($document, $server));
			$steps[] = ['step' => 'server', 'ok' => true, 'detail' => ''];
			$steps[] = ['step' => 'user', 'ok' => $reply->accepted, 'detail' => $reply->accepted ? '' : 'The server rejected the user name or password.'];
			$groups = $reply->groups();
		} catch (RadiusFailure $failure) {
			$steps[] = ['step' => 'server', 'ok' => false, 'detail' => $failure->getMessage()];
		}
		return ['steps' => $steps, 'containers' => [], 'groups' => $groups];
	}

	private function caPem(DOMDocument $document, AuthServer $server): ?string {
		$refid = $server->text('ldap_caref');
		return $refid === '' || $refid === 'global' ? null : $this->authorities->pem($document, $refid);
	}

	/** @return array<string,string> */
	private function nas(DOMDocument $document, AuthServer $server): array {
		$nas = ['identifier' => $this->nasIdentifier];
		$wanted = $server->text('radius_nasip_attribute');
		if ($wanted === '') return $nas;
		if (filter_var($wanted, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) return $nas + ['ip' => $wanted];
		$name = preg_replace('/[^a-z0-9_]/', '', $wanted);
		if ($name === '' || $name === null) return $nas;
		$ip = (new \DOMXPath($document))->evaluate('string(/freesense/interfaces/' . $name . '/ipaddr)');
		return is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $nas + ['ip' => $ip] : $nas;
	}
}
