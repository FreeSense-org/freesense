<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use FreeSense\DynamicDns\Net\HttpResponse;
use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** The services that take one request with the values in the address: the "nic/update" family and token links. */
final readonly class UrlProvider implements Provider {
	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$e = static fn(string $value): string => rawurlencode($value);
		$host = $e($r->host);
		$ip = $e($r->address);
		$user = $e($r->username);
		$pass = $e($r->password);
		$wild = $r->wildcard ? 'ON' : 'OFF';
		$mx = $e($r->mx);
		$basic = [$r->username, $r->password];
		// The classic DynDNS2 parameters with wildcard and mail exchanger.
		$classic = "system=dyndns&hostname=$host&myip=$ip&wildcard=$wild&mx=$mx&backmx=NO";
		$easy = "hostname=$host&myip=$ip&wildcard=$wild&mx=$mx&backmx=";
		$simple = "hostname=$host&myip=$ip";
		$v6 = $r->family === 6;
		[$url, $auth] = match ($r->type) {
			'dyndns', 'dyndns-static', 'dyndns-custom' => ["https://members.dyndns.org/nic/update?$classic", $basic],
			'selfhost' => ["https://carol.selfhost.de/nic/update?$classic", $basic],
			'ovh-dynhost' => ["https://www.ovh.com/nic/update?$classic", $basic],
			'easydns', 'easydns-v6' => ["https://members.easydns.com/dyn/dyndns.php?$easy", $basic],
			'loopia' => ["https://dyndns.loopia.se/?system=custom&hostname=$host&myip=$ip&wildcard=$wild&mx=$mx&backmx=NO", $basic],
			'noip', 'noip-free' => ["https://dynupdate.no-ip.com/nic/update?$simple", $basic],
			'noip-v6', 'noip-free-v6' => ["https://dynupdate.no-ip.com/nic/update?hostname=$host&myipv6=$ip", $basic],
			'opendns' => ["https://updates.opendns.com/nic/update?hostname=$host", $basic],
			'dnsomatic' => ["https://updates.dnsomatic.com/nic/update?$simple&wildcard=$wild&mx=$mx&backmx=NOCHG", $basic],
			'domeneshop', 'domeneshop-v6' => ["https://api.domeneshop.no/v0/dyndns/update?$simple", $basic],
			'nicru', 'nicru-v6' => ["https://api.nic.ru/dyndns/update?hostname=$host&" . ($v6 ? 'ipv6' : 'myip') . "=$ip", $basic],
			'duiadns', 'duiadns-v6' => ["https://ipv4.duiadns.net/dyndns.duia?$simple", $basic],
			'he-net', 'he-net-v6' => ["https://dyn.dns.he.net/nic/update?hostname=$host&password=$pass&myip=$ip", null],
			'he-net-tunnelbroker' => ["https://ipv4.tunnelbroker.net/nic/update?$simple", $basic],
			'strato' => ["https://dyndns.strato.com/nic/update?$simple", $basic],
			'spdyn', 'spdyn-v6' => ["https://update.spdyn.de/nic/update?$simple", $basic],
			'all-inkl' => ["https://dyndns.kasserver.com/?myip=$ip", $basic],
			'citynetwork' => ["https://dyndns.citynetwork.se/nic/update?$simple", $basic],
			'eurodns' => ["https://update.eurodyndns.org/update/?$simple", $basic],
			'dyfi' => ["https://www.dy.fi/nic/update?hostname=$host", $basic],
			'zoneedit' => ["https://dynamic.zoneedit.com/auth/dynamic.html?host=$host&dnsto=$ip", $basic],
			'googledomains' => ['https://domains.google.com/nic/update', $basic],
			'glesys' => ['https://api.glesys.com/domain/updaterecord/format/json', $basic],
			// The freeDNS token is the query itself, as copied from the account page.
			'freedns', 'freedns-v6' => ['https://freedns.afraid.org/dynamic/update.php?' . trim($r->password) . "&address=$ip", null],
			'freedns2' => ["https://sync.afraid.org/u/$pass/?$simple", null],
			'freedns2-v6' => ["https://v6.sync.afraid.org/u/$pass/?$simple", null],
			'dnsexit' => ["https://api.dnsexit.com/dns/ud/?apikey=$pass&host=$host&ip=$ip", null],
			'dynv6', 'dynv6-v6' => ['https://dynv6.com/api/update?' . ($v6 ? 'ipv6' : 'ipv4') . "=$ip&hostname=$host&token=$pass", null],
			'desec' => ["https://update.dedyn.io/?hostname=$host&myipv4=$ip&myipv6=preserve", null],
			'desec-v6' => ["https://update6.dedyn.io/?hostname=$host&myipv4=preserve&myipv6=$ip", null],
			'dnsmadeeasy' => ["https://cp.dnsmadeeasy.com/servlet/updateip?password=$pass&id=$host&ip=$ip"
				. ($r->username === '' ? '' : "&username=$user"), null],
			'namecheap' => ["https://dynamicdns.park-your-domain.com/update?host=$host&domain={$e($r->domain)}&password="
				. $e(trim($r->password)) . "&ip=$ip", null],
			'gratisdns' => ["https://ssl.gratisdns.dk/ddns.phtml?u=$user&p=$pass&h=$host&d={$e($r->domain)}&i=$ip", null],
			// DyNS offers no HTTPS endpoint; kept as in 1.2.
			'dyns' => ["http://www.dyns.net/postscript011.php?username=$user&password=$pass&host=$host", null],
			default => throw new ProviderError('The Dynamic DNS service provided is not supported.'),
		};
		$headers = str_starts_with($r->type, 'desec') ? ['Authorization' => 'Token ' . $r->password] : [];
		$body = match ($r->type) {
			'googledomains' => http_build_query(['hostname' => $r->host, 'myip' => $r->address, 'offline' => 'no']),
			'glesys' => http_build_query(['recordid' => $r->fqdn(), 'data' => $r->address]),
			default => null,
		};
		$response = $session->request($url, $body === null ? 'GET' : 'POST', $headers, $body, $auth);
		return self::judge($r, $response);
	}

	/** Read the answer the way each service words it. */
	private static function judge(UpdateRequest $r, HttpResponse $response): UpdateResult {
		$data = $response->body;
		$status = $response->status;
		$unknown = UpdateResult::failure('Unknown response from the service (HTTP ' . $status . ').');
		/** @param list<array{string,bool,string}> $rules */
		$first = static function (array $rules) use ($data, $unknown): UpdateResult {
			foreach ($rules as [$pattern, $ok, $message]) {
				if (preg_match($pattern, $data) === 1) return $ok ? UpdateResult::success($message) : UpdateResult::failure($message);
			}
			return $unknown;
		};
		$changed = [true, 'IP address changed successfully.'];
		$same = ['/nochg/i', true, 'No change in IP address.'];
		$byStatus = static fn(array $good): UpdateResult => in_array($status, $good, true) ? UpdateResult::success()
			: ($status === 401 ? UpdateResult::failure('User authorization failed.') : $unknown);
		$base = preg_replace('/-v6\z/', '', $r->type);
		return match (true) {
			in_array($base, ['domeneshop'], true) => $byStatus([204]),
			in_array($base, ['desec', 'dynv6'], true) => $byStatus([200]),
			$r->type === 'noip-v6' || $r->type === 'noip-free-v6' => self::noIpCode($data),
			in_array($base, ['freedns'], true) => $first([['/has not changed\./i', true, 'No change in IP address.'],
				['/Updated/i', ...$changed]]),
			$base === 'freedns2' => $first([['/No IP change detected/i', true, 'No change in IP address.'], ['/Updated/i', ...$changed]]),
			$base === 'dnsexit' => $first([['/IP not changed/i', true, 'No change in IP address.'], ['/Success/i', ...$changed]]),
			$base === 'easydns' => $first([['/NOACCESS/i', false, 'Authentication failed: username or password incorrect.'],
				['/NOSERVICE/i', false, 'Dynamic DNS service is disabled for this domain.'], ['/ILLEGAL INPUT/i', false, 'Illegal input.'],
				['/TOOSOON/i', false, 'Too soon since the last update.'], ['/NOERROR/i', true, 'IP updated successfully.']]),
			$base === 'zoneedit' => $first([['/\b7(99|00)\b/', false, 'Update failed.'], ['/\b20[01]\b/', ...$changed]]),
			$base === 'dyns' => $first([['/400/', false, 'Bad request.'], ['/402/', false, 'Update too soon.'], ['/403/', false, 'Server database error.'],
				['/405/', false, 'The hostname does not belong to this user.'], ['/200/', ...$changed]]),
			$base === 'dnsmadeeasy' => match (trim($data)) {
				'success' => UpdateResult::success(),
				'error-record-ip-same' => UpdateResult::success('No change in IP address.'),
				'error-auth' => UpdateResult::failure('Invalid username or password.'),
				'error-auth-suspend' => UpdateResult::failure('Account suspended.'),
				'error-auth-voided' => UpdateResult::failure('Account revoked.'),
				'error-record-invalid' => UpdateResult::failure('The record does not exist.'),
				'error-record-auth' => UpdateResult::failure('No access to this record.'),
				default => $unknown,
			},
			$base === 'namecheap' => self::namecheap($data, $unknown),
			$base === 'gratisdns' => $first([['/Forkerte/i', false, 'Wrong values.'], ['/Bruger login/i', false, 'User login failed.'],
				['/kan IKKE administreres/i', false, 'The user may not administer this domain.'], ['/OK/i', ...$changed]]),
			$base === 'glesys' => $first([['/OK/i', ...$changed]]),
			$base === 'all-inkl' => preg_match('/good\s' . preg_quote($r->address, '/') . '/i', $data) === 1 ? UpdateResult::success()
				: ($status === 401 ? UpdateResult::failure('Invalid username or password.')
				: $first([['/good\s*\z/i', true, 'No change in IP address.']])),
			$base === 'strato' => preg_match('/good\s' . preg_quote($r->address, '/') . '/i', $data) === 1 ? UpdateResult::success()
				: $first([['/good/i', false, 'The service answered with another address.'], $same, ['/badauth/i', false, 'Invalid username or password.'],
					['/nohost/i', false, 'Invalid hostname.'], ['/abuse/i', false, 'Too many requests, please wait.']]),
			// Every other service answers with the DynDNS2 return words.
			default => $first([
				['/badauth|noauth/i', false, 'User authorization failed.'], ['/notfqdn/i', false, 'The hostname is not fully qualified.'],
				['/nohost/i', false, 'No such host in this account.'], ['/numhost/i', false, 'Too many hosts in one update.'],
				['/badagent/i', false, 'The service rejected this client.'], ['/!donator/i', false, 'Feature not available for this account.'],
				['/abuse/i', false, 'The host name is blocked for update abuse.'], ['/badip/i', false, 'The service rejected the IP address.'],
				['/dnserr|\b911\b/i', false, 'Server side error. Try again later.'], $same, ['/good|\bsuccess\b/i', ...$changed],
				['/error/i', false, 'Server side error.']]),
		};
	}

	private static function noIpCode(string $data): UpdateResult {
		// "good <ip>" and "nochg <ip>" are the current answers; the numbered codes are the older IPv6 form 1.2 reads.
		if (preg_match('/\A\s*(good|nochg)\b/i', $data) === 1) return UpdateResult::success();
		$code = trim((string)substr((string)strrchr(trim($data), ':'), 1));
		return match ($code) {
			'0', '12' => UpdateResult::success('IP address is current, no update performed.'),
			'1', '11' => UpdateResult::success('DNS hostname update successful.'),
			'2' => UpdateResult::failure('Hostname supplied does not exist.'),
			'3' => UpdateResult::failure('Invalid username.'),
			'4' => UpdateResult::failure('Invalid password.'),
			'5' => UpdateResult::failure('Too many updates sent.'),
			'6', '99', '100' => UpdateResult::failure('The account or client is disabled.'),
			'7' => UpdateResult::failure('Invalid IP address.'),
			'8' => UpdateResult::failure('Disabled or locked hostname.'),
			default => UpdateResult::failure('Unknown response from the service.'),
		};
	}

	private static function namecheap(string $data, UpdateResult $unknown): UpdateResult {
		if (preg_match('/<ErrCount>\s*0\s*<\/ErrCount>/i', str_replace("\0", '', $data)) === 1) return UpdateResult::success();
		if (preg_match('/<Err1>([^<]{1,200})<\/Err1>/i', str_replace("\0", '', $data), $match) === 1) {
			return UpdateResult::failure(trim($match[1]));
		}
		return $unknown;
	}
}
