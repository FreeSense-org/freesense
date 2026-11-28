<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\PppServer;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Ppp\MpdScript;
use InvalidArgumentException;

/**
 * The mpd5 files of the PPPoE servers and the L2TP server (pinned vpn_pppoe_configure(), vpn_l2tp_configure() and their
 * updatesecret functions), rendered without side effects. `$dns` is the client DNS list the caller chose: the configured
 * servers, or the pinned fallback (LAN address when the resolver runs, then the system servers); mpd takes two.
 */
final readonly class MpdServerConfig {
	public const string POES_UP = '/usr/local/libexec/freesense-ppp-poes-up';
	public const string POES_DOWN = '/usr/local/libexec/freesense-ppp-poes-down';
	public const string L2TP_UP = '/usr/local/libexec/freesense-ppp-l2tp-up';
	public const string L2TP_DOWN = '/usr/local/libexec/freesense-ppp-l2tp-down';

	/** @param list<string> $dns */
	public function __construct(private array $dns = []) {}

	/** Pinned vpn_ppp_server_get_dns(): the first two usable IPv4 servers. */
	public static function dnsServers(string $dns1, string $dns2, ?string $lanAddress, array $system): array {
		$v4 = static fn(string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
		if ($v4($dns1)) {
			return $v4($dns2) ? [$dns1, $dns2] : [$dns1];
		}
		$servers = $lanAddress !== null && $v4($lanAddress) ? [$lanAddress] : [];
		foreach ($system as $ip) {
			if (is_string($ip) && $v4($ip) && !str_starts_with($ip, '127.')) {
				$servers[] = $ip;
			}
		}
		return array_slice(array_values(array_unique($servers)), 0, 2);
	}

	/** @return array{mpd.conf:string,mpd.secret:string} */
	public function pppoe(array $s, string $device): array {
		if (!InterfaceBinding::validDevice($device) || !preg_match('/\A[1-9][0-9]{0,3}\z/', $s['pppoeid'] ?? '')) {
			throw new InvalidArgumentException('The PPPoE server needs its interface and identifier.');
		}
		$radius = $s['radius'] ?? [];
		$server = is_array($radius['server'] ?? null) ? $radius['server'] : [];
		$server2 = is_array($radius['server2'] ?? null) ? $radius['server2'] : [];
		$useRadius = isset($server['enable']);
		$units = max(1, (int)($s['n_pppoe_units'] ?? 1));
		$remote = self::ipv4($s['remoteip'] ?? '');
		$local = self::ipv4($s['localip'] ?? '');
		$last = long2ip(ip2long($remote) + $units - 1);
		$logins = (int)($s['n_pppoe_maxlogin'] ?? 0) > 0 ? (int)$s['n_pppoe_maxlogin'] : 1;
		$m = (new MpdScript())->label('startup')->blank()->label('poes')
			->command("set ippool add p0 $remote $last")->blank()
			->command('create bundle template poes_b')->command('set bundle enable compression')->blank()
			->command('set ccp yes mppc')->command('set mppc yes e40')->command('set mppc yes e128')->command('set mppc yes stateless')->blank()
			->command('set iface name poes' . $s['pppoeid'] . '-')->command('set iface group pppoe')
			->command('set iface up-script ' . self::POES_UP)->command('set iface down-script ' . self::POES_DOWN)
			->command('set iface idle 0')->command('set iface disable on-demand')->command('set iface disable proxy-arp')
			->command('set iface enable tcpmssfix')->command('set iface mtu 1500')->blank()
			->command('set ipcp no vjcomp')
			->command("set ipcp ranges $local/32 " . ($useRadius && isset($radius['radiusissueips']) ? '0.0.0.0/0' : 'ippool p0'));
		if ($this->dns !== []) {
			$m->command('set ipcp dns ' . implode(' ', array_slice($this->dns, 0, 2)));
		}
		$m->blank()->command('create link template poes_l pppoe')->command('set link action bundle poes_b')->blank()
			->command("set auth max-logins $logins")->blank()->command("set pppoe iface $device")->blank()
			->command('set link no multilink')->command('set link no pap chap')
			->command('set link enable ' . (($s['paporchap'] ?? '') === 'chap' ? 'chap' : 'pap'))
			->command('set link keep-alive 60 180')->command('set link max-redial -1')->command('set link mru 1492')
			->command('set link latency 1')->command('set link enable incoming');
		if ($useRadius) {
			$m->command('set radius server ' . MpdScript::quote((string)($server['ip'] ?? '')) . ' ' . MpdScript::quote((string)($server['secret'] ?? ''))
				. self::ports($server['port'] ?? '', $server['acctport'] ?? ''));
			if (isset($server2['enable'])) {
				$m->command('set radius server ' . MpdScript::quote((string)($server2['ip'] ?? '')) . ' '
					. MpdScript::quote((string)($server2['secret2'] ?? $server2['secret'] ?? '')) . self::ports($server2['port'] ?? '', $server2['acctport'] ?? ''));
			}
			$m->command('set radius retries 3')->command('set radius timeout 10')->command('set auth enable radius-auth');
			if (isset($radius['accounting'])) {
				$m->command('set auth enable radius-acct');
			}
			$update = (string)($radius['acct_update'] ?? $server['acct_update'] ?? '');
			if ($update !== '' && ctype_digit($update) && (int)$update > 0) {
				$m->command('set auth acct-update ' . (int)$update);
			}
			$nas = (string)($radius['nasip'] ?? $server['nasip'] ?? '');
			if (filter_var($nas, FILTER_VALIDATE_IP) !== false) {
				$m->command("set radius me $nas");
			}
		}
		return ['mpd.conf' => $m->text(), 'mpd.secret' => self::secrets($s['users'] ?? [])];
	}

	/** @return array{mpd.conf:string,mpd.secret:string} */
	public function l2tp(array $s, ?string $listen): array {
		$radius = $s['radius'] ?? [];
		$useRadius = isset($radius['enable']);
		$issue = $useRadius && isset($radius['radiusissueips']);
		$local = self::ipv4($s['localip'] ?? '');
		$m = (new MpdScript())->blank()->label('startup')->blank()->label('l2tps');
		if (!$issue) {
			$remote = self::ipv4($s['remoteip'] ?? '');
			$last = long2ip(ip2long($remote) + max(1, (int)($s['n_l2tp_units'] ?? 1)) - 1);
			$m->command("set ippool add p0 $remote $last");
		}
		$m->blank()->command('create bundle template l2tp_b')->command('set bundle enable compression')->command('set bundle yes crypt-reqd')->blank()
			->command('set ccp yes mppc')->blank()->command('set iface name l2tps')->command('set iface group l2tp')
			->command('set iface up-script ' . self::L2TP_UP)->command('set iface down-script ' . self::L2TP_DOWN)
			->command('set iface disable on-demand')->command('set iface enable proxy-arp')->blank()
			->command('set ipcp yes vjcomp')->command("set ipcp ranges $local/32 " . ($issue ? '0.0.0.0/0' : 'ippool p0'));
		if ($this->dns !== []) {
			$m->command('set ipcp dns ' . implode(' ', array_slice($this->dns, 0, 2)));
		}
		$auth = ['chap' => 'chap', 'chap-msv2' => 'chap-msv2'][$s['paporchap'] ?? ''] ?? 'pap';
		$m->blank()->command('create link template l2tp_l l2tp')->command('set link action bundle l2tp_b')->blank()
			->command('set link yes acfcomp protocomp')->command('set link enable multilink')->command('set link no pap chap chap-msv2')
			->command("set link enable $auth");
		if ($listen !== null && filter_var($listen, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
			$m->command("set l2tp self $listen");
		}
		$m->command('set link keep-alive 10 180')->command('set link enable incoming');
		$mtu = (string)($s['mtu'] ?? '');
		if ($mtu !== '' && ctype_digit($mtu)) {
			$m->command('set link mtu ' . (int)$mtu);
		}
		if (($s['secret'] ?? '') !== '') {
			$m->command('set l2tp secret ' . MpdScript::quote($s['secret']));
		}
		if ($useRadius) {
			$m->command('set radius server ' . self::ipv4((string)($radius['server'] ?? '')) . ' ' . MpdScript::quote((string)($radius['secret'] ?? '')))
				->command('set radius retries 3')->command('set radius timeout 10')->command('set auth disable internal')
				->command('set auth enable radius-auth');
			if (isset($radius['accounting'])) {
				$m->command('set auth enable radius-acct');
			}
		}
		return ['mpd.conf' => $m->text(), 'mpd.secret' => self::secrets($s['users'] ?? [])];
	}

	/** One user per line: `name "password" [ip]`. A leading `!` would make mpd run the secret as a command (upstream issue 10275). */
	public static function secrets(array $users): string {
		$text = "\n\n";
		foreach ($users as $user) {
			$name = (string)($user['name'] ?? '');
			$ip = (string)($user['ip'] ?? '');
			if (preg_match(PppoeServers::USERNAME, $name) !== 1 || ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP) === false)) {
				continue;
			}
			$text .= $name . ' ' . MpdScript::quote(ltrim((string)($user['password'] ?? ''), '!')) . ($ip === '' ? ' ' : " $ip") . "\n";
		}
		return $text;
	}

	private static function ports(string $port, string $acct): string {
		$valid = static fn(string $value): bool => ctype_digit($value) && (int)$value >= 1 && (int)$value <= 65535;
		return !$valid($port) ? '' : ' ' . (int)$port . ($valid($acct) ? ' ' . (int)$acct : '');
	}

	private static function ipv4(string $value): string {
		if (filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
			throw new InvalidArgumentException('The server needs valid IPv4 addresses.');
		}
		return $value;
	}
}
