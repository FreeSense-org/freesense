<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Auth\Accounts\PasswordHasher;
use FreeSense\Auth\LocalPrivileges;
use FreeSense\Auth\PasswordSignIn;
use FreeSense\Auth\Servers\AuthServer;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\RadiusClient;
use FreeSense\Auth\Servers\RadiusFailure;
use FreeSense\Auth\Servers\RadiusReply;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\XmlText;
use FreeSense\CaptivePortal\ZoneSettings;

/**
 * Check a login against the zone's servers: none, the Local Database, LDAP or RADIUS (with RADIUS MAC authentication).
 * A server that cannot be reached never accepts. Passwords and secrets are never logged.
 */
final readonly class PortalAuthenticator {
	public const string PRIVILEGE = 'user-services-captiveportal-login';
	private const string DUMMY_HASH = PasswordSignIn::DUMMY_HASH;

	/** @param Closure():int $now */
	public function __construct(private PasswordHasher $hasher, private RadiusClient $radius, private ExternalAuthenticator $external,
		private AuthServers $servers, private ?Closure $now = null) {}

	public static function macFormat(string $mac, string $format): string {
		$parts = explode(':', $mac);
		if (count($parts) !== 6) return $mac;
		return match ($format) {
			'singledash' => "$parts[0]$parts[1]$parts[2]-$parts[3]$parts[4]$parts[5]",
			'ietf' => implode('-', $parts),
			'cisco' => "$parts[0]$parts[1].$parts[2]$parts[3].$parts[4]$parts[5]",
			'unformatted' => implode('', $parts),
			default => $mac,
		};
	}

	/**
	 * @param string $context `first`, `second` (the secondary servers) or `radmac`
	 * @param array{mac:?string,ip:string,port:int,station:string} $client
	 */
	public function authenticate(DOMDocument $doc, string $zoneName, string $username, string $password, array $client, string $context): AuthResult {
		$zone = PortalConfig::zone($doc, $zoneName);
		$method = PortalConfig::text($zone, 'auth_method');
		$format = PortalConfig::text($zone, 'radmac_format');
		if ($method === 'none') {
			return new AuthResult(true, 'none', 'ACCEPT', '', [], $username === '' ? 'unauthenticated' : $username);
		}
		if (!in_array($method, ['authserver', 'radmac'], true)) {
			return new AuthResult(null, '', 'ERROR', 'Internal Error', [], $username);
		}
		$radmac = $context === 'radmac';
		if ($radmac) {
			if ($client['mac'] === null || $method !== 'radmac') return new AuthResult(null, '', 'ERROR', 'Internal Error', [], $username);
			$username = self::macFormat($client['mac'], $format);
			$password = PortalConfig::text($zone, 'radmac_secret');
		}
		$best = null;
		$level = -1;
		foreach (ZoneSettings::list($zone, $context === 'second' ? 'auth_server2' : 'auth_server') as $selected) {
			$name = explode(' - ', $selected, 2)[1] ?? $selected;
			$server = $selected === ZoneSettings::LOCAL_SERVER ? null : $this->servers->find($doc, $name);
			if ($selected !== ZoneSettings::LOCAL_SERVER && $server === null) continue;
			if ($radmac && $server?->type() !== 'radius') continue;
			$result = match ($server?->type()) {
				null => $this->local($doc, $zone, $username, $password),
				'radius' => $this->radius($doc, $zone, $zoneName, $server, $username, $password, $client, $radmac),
				default => $this->ldap($doc, $server, $username, $password),
			};
			// Success beats a reasoned refusal, which beats a plain refusal, which beats an unreachable server.
			$value = $result->accepted === true ? 3 : ($result->accepted === null ? 0 : (isset($result->attributes['reply_message']) ? 2 : 1));
			if ($value >= $level) {
				$level = $value;
				$best = $result;
			}
			if ($level === 3) break;
		}
		return $best ?? new AuthResult(null, '', 'ERROR', 'Internal Error', [], $username);
	}

	private function local(DOMDocument $doc, DOMElement $zone, string $username, string $password): AuthResult {
		$path = new DOMXPath($doc);
		$hash = '';
		if ($username !== '' && strlen($username) <= 128) {
			$users = $path->query('/freesense/system/user[name=' . DOMXPath::quote($username) . ']');
			if ($users->length === 1) $hash = XmlText::of($users->item(0), 'bcrypt-hash') ?: XmlText::of($users->item(0), 'sha512-hash');
		}
		// An unknown user costs the same verification.
		$verified = strlen($password) <= 512 && $this->hasher->verify($password, $hash !== '' ? $hash : self::DUMMY_HASH) && $hash !== '';
		$owner = $verified ? LocalPrivileges::resolve($path, $username, $this->time()) : null;
		if ($owner === null) return new AuthResult(false, 'Local Auth', 'FAILURE', 'Invalid credentials specified', [], $username);
		if (PortalConfig::has($zone, 'localauth_priv') && !in_array(self::PRIVILEGE, $owner->grants, true)) {
			return new AuthResult(false, 'Local Auth', 'FAILURE', 'Access Denied', [], $username);
		}
		return new AuthResult(true, 'Local Auth', 'ACCEPT', '', [], $username);
	}

	private function ldap(DOMDocument $doc, AuthServer $server, string $username, string $password): AuthResult {
		// An empty password would be an anonymous bind.
		if ($username === '' || $password === '' || strlen($username) > 253 || strlen($password) > 512) {
			return new AuthResult(false, 'ldap', 'FAILURE', 'Invalid credentials specified', [], $username);
		}
		return $this->external->authenticate($doc, $server, $username, $password) !== null
			? new AuthResult(true, 'ldap', 'ACCEPT', '', [], $username)
			: new AuthResult(false, 'ldap', 'FAILURE', 'Invalid credentials specified', [], $username);
	}

	private function radius(DOMDocument $doc, DOMElement $zone, string $zoneName, AuthServer $server, string $username, string $password,
		array $client, bool $radmac): AuthResult {
		$format = PortalConfig::text($zone, 'radmac_format');
		$nas = ['identifier' => PortalConfig::text($zone, 'radiusnasid') ?: "CaptivePortal-$zoneName", 'port' => (string)min(99999, $client['port']),
			'port_type' => '15', 'framed_ip' => $client['ip'], 'called_station' => $client['station']];
		if ($client['mac'] !== null) $nas['calling_station'] = self::macFormat($client['mac'], $format);
		$address = self::nasAddress($doc, $server);
		if ($address !== null) $nas['ip'] = $address;
		if ($username === '' || (!$radmac && $password === '')) {
			return new AuthResult(false, 'radius', 'FAILURE', 'Invalid credentials specified', [], $username);
		}
		try {
			$reply = $this->radius->authenticate($server, $username, $password, $nas);
		} catch (RadiusFailure) {
			return new AuthResult(null, 'radius', 'ERROR', 'Error : could not connect to authentication server.', [], $username);
		}
		$attributes = self::attributes($reply);
		$status = $radmac ? 'MACHINE LOGIN' : ($reply->accepted ? 'ACCEPT' : 'FAILURE');
		return new AuthResult($reply->accepted, 'radius', $reply->accepted ? $status : 'FAILURE',
			$attributes['reply_message'] ?? ($reply->accepted ? '' : ($radmac ? 'RADIUS MAC Authentication Failed.' : 'Invalid credentials specified')),
			$attributes, $radmac ? 'unauthenticated' : $username);
	}

	public static function nasAddress(DOMDocument $doc, AuthServer $server): ?string {
		$wanted = $server->text('radius_nasip_attribute');
		if (filter_var($wanted, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) return $wanted;
		$role = preg_replace('/[^a-z0-9_]/', '', $wanted) ?: 'wan';
		$ip = (string)(new DOMXPath($doc))->evaluate("string(/freesense/interfaces/$role/ipaddr)");
		return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false ? null : $ip;
	}

	/** The reply attributes the portal applies (standard, WISPr 14122 and ChilliSpot 14559), as 1.2 read them. */
	public static function attributes(RadiusReply $reply): array {
		$out = [];
		$integer = static fn(string $value): ?int => strlen($value) === 4 ? unpack('N', $value)[1] : null;
		foreach ($reply->raw as [$type, $value]) {
			$name = match ($type) { 27 => 'session_timeout', 28 => 'idle_timeout', 85 => 'interim_interval', default => null };
			if ($name !== null && ($number = $integer($value)) !== null) $out[$name] = $number;
			if ($type === 18) $out['reply_message'] = substr((string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value), 0, 253);
			if ($type === 25) $out['class'][] = $value;
			if ($type !== 26 || strlen($value) < 6) continue;
			$vendor = unpack('N', substr($value, 0, 4))[1];
			$code = ord($value[4]);
			$data = substr($value, 6, max(0, ord($value[5]) - 2));
			if ($vendor === 14122) {
				if ($code === 4 && ZoneSettings::url($data)) $out['url_redirection'] = $data;
				if ($code === 7 && ($number = $integer($data)) !== null) $out['bw_up'] = $number;
				if ($code === 8 && ($number = $integer($data)) !== null) $out['bw_down'] = $number;
				if ($code === 9) {
					$time = strtotime((string)preg_replace(['/(\d+)T(\d+)/', '/\+(\d+):(\d+)$/'], ['$1 $2', ' +$1$2'], substr($data, 0, 64)));
					if ($time !== false) $out['session_terminate_time'] = $time;
				}
			} elseif ($vendor === 14559 && $code === 3 && ($number = $integer($data)) !== null) {
				$out['maxbytes'] = $number;
			}
		}
		return $out;
	}

	private function time(): int {
		return $this->now === null ? time() : ($this->now)();
	}
}
