<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Ppp;

use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The mpd5 client configuration of one PPP interface (pinned interface_ppps_configure()), rendered without side effects
 * from the stored `ppps/ppp` record and facts the caller observed: the real port MTUs, the resolved PPTP/L2TP addresses,
 * whether the interface carries the IPv4 default gateway and whether learned DNS servers are allowed.
 */
final readonly class PppClientConfig {
	public const string LINKUP = '/usr/local/libexec/freesense-ppp-linkup';
	public const string LINKDOWN = '/usr/local/libexec/freesense-ppp-linkdown';

	/**
	 * @param array<string,string> $ppp stored record from PppLinks::stored() (decoded secrets)
	 * @param array<string,string> $iface the interface fields (descr, mtu, ipaddrv6)
	 * @param array<string,int> $portMtu observed MTU per port device
	 * @param list<string> $localIps resolved local address per link (PPTP/L2TP)
	 * @param list<string> $peers resolved peer address per link (PPTP/L2TP)
	 */
	public function __construct(private string $role, private array $ppp, private array $iface, private array $portMtu = [],
		private bool $defaultRoute = false, private bool $dnsAllowOverride = false, private array $localIps = [], private array $peers = []) {
		if (!InterfaceBinding::validRole($role) || !in_array($ppp['type'] ?? '', PppLinks::TYPES, true)) {
			throw new InvalidArgumentException('A PPP interface needs an assigned role and a known link type.');
		}
	}

	public function type(): string {
		return $this->ppp['type'] === 'ppp' ? 'modem' : $this->ppp['type'];
	}

	/** @return list<string> */
	public function ports(): array {
		return array_values(array_filter(explode(',', $this->ppp['ports'] ?? ''), static fn(string $port): bool => $port !== ''));
	}

	/** The label mpd starts (`-s ppp <label>`), as pinned: `<type>client`. */
	public function label(): string {
		return $this->ppp['type'] . 'client';
	}

	public function render(): string {
		$q = MpdScript::quote(...);
		$ppp = $this->ppp;
		$type = $this->type();
		$ports = $this->ports();
		$device = $ppp['if'] ?? '';
		if (!InterfaceBinding::validDevice($device) || $ports === []) {
			throw new InvalidArgumentException('The PPP record needs a device and at least one link.');
		}
		$multilink = isset($ppp['pppoe-multilink-over-singlelink']) || count($ports) > 1 ? 'enable' : 'disable';
		$ondemand = isset($ppp['ondemand']) ? 'enable' : 'disable';
		$idle = (int)($ppp['idletimeout'] ?? 0);
		if ($type === 'modem') {
			$local = filter_var($ppp['localip'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? $ppp['localip'] : '0.0.0.0';
			$gateway = filter_var($ppp['gateway'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? $ppp['gateway'] : '10.64.64.' . (int)($ppp['ptpid'] ?? 0);
			$ranges = "$local/0 $gateway/0";
		} else {
			$ranges = '0.0.0.0/0 0.0.0.0/0';
		}
		$username = $ppp['username'] ?? '';
		$password = $ppp['password'] ?? '';
		if ($type === 'modem' && $username === '') {
			[$username, $password] = ['user', 'none'];
		} elseif ($type === 'modem' && $password === '') {
			$password = 'none';
		}
		$ints = static fn(string $name): array => array_map('intval', array_map('trim', explode(',', $ppp[$name] ?? '')));
		$bandwidths = $ints('bandwidth');
		$mtus = isset($ppp['mtu']) ? $ints('mtu') : [];
		$mrus = isset($ppp['mru']) ? $ints('mru') : [];
		$mrrus = isset($ppp['mrru']) ? $ints('mrru') : [];
		$defaultMtu = (int)($this->iface['mtu'] ?? 0) > 0 ? (int)$this->iface['mtu'] : 1492;

		$s = (new MpdScript())->label('startup')->raw("\t# configure the console")->command('set console close')
			->raw("\t# configure the web server")->command('set web close')->blank()
			->label('default')->label($ppp['type'] . 'client')
			->command('create bundle static ' . $this->role)->command('set bundle period 6')->command('set bundle lowat 0')
			->command('set bundle hiwat 0')->command('set bundle min-con 3')->command('set bundle min-dis 6')
			->command('set bundle enable bw-manage');
		if (trim($this->iface['ipaddrv6'] ?? '') !== '') {
			$s->command('set bundle enable ipv6cp');
		}
		$s->command('set iface name ' . $device);
		if (isset($this->iface['descr'])) {
			$s->command('set iface description ' . $q($this->iface['descr']));
		}
		if ($this->defaultRoute) {
			$s->command('set iface route default');
		}
		$s->command("set iface $ondemand on-demand")->command("set iface idle $idle");
		if (isset($ppp['ondemand'])) {
			$s->command('set iface addrs 10.10.1.1 10.10.1.2');
		}
		if (isset($ppp['mtu-override']) && !isset($ppp['pppoe-multilink-over-singlelink'])) {
			$mtu = $defaultMtu;
			foreach ($ports as $i => $port) {
				$value = ($mtus[$i] ?? 0) > 0 ? $mtus[$i] : $defaultMtu;
				if ($type === 'pppoe' && isset($this->portMtu[$port])) {
					$value = min($value, $this->portMtu[$port] - 8);
				}
				$mtu = min($mtu, $value);
			}
			$s->command("set iface mtu $mtu override");
		}
		$s->command('set iface ' . (isset($ppp['tcpmssfix']) ? 'disable' : 'enable') . ' tcpmssfix')
			->command('set iface up-script ' . self::LINKUP)->command('set iface down-script ' . self::LINKDOWN)
			->command("set ipcp ranges $ranges");
		if (isset($ppp['vjcomp'])) {
			$s->command('set ipcp no vjcomp');
		}
		if ($this->dnsAllowOverride) {
			$s->command('set ipcp enable req-pri-dns')->command('set ipcp enable req-sec-dns');
		}
		if (!isset($ppp['verbose_log'])) {
			$s->raw("\t#log -bund -ccp -chat -iface -ipcp -lcp -link");
		}
		foreach ($ports as $i => $port) {
			$s->blank()->command("create link static {$this->role}_link$i $type")->command('set link action bundle ' . $this->role)
				->command("set link $multilink multilink")->command('set link keep-alive 10 60')->command('set link max-redial 0');
			foreach (['shortseq', 'acfcomp', 'protocomp'] as $flag) {
				if (isset($ppp[$flag])) {
					$s->command("set link no $flag");
				}
			}
			$s->command('set link disable chap pap')->command('set link accept chap pap eap')->command('set link disable incoming');
			if (($bandwidths[$i] ?? 0) > 0) {
				$s->command('set link bandwidth ' . $bandwidths[$i]);
			}
			$mtu = ($mtus[$i] ?? 0) > 0 ? $mtus[$i] : $defaultMtu;
			if ($type === 'pppoe' && isset($this->portMtu[$port])) {
				$mtu = min($mtu, $this->portMtu[$port] - 8);
			}
			$plain = !isset($ppp['pppoe-multilink-over-singlelink']) && !isset($ppp['mtu-override']);
			if ($plain && !($type === 'pppoe' && $mtu > 1492)) {
				// PPPoE above 1492 bytes uses `set pppoe max-payload` below (RFC 4638).
				$s->command("set link mtu $mtu");
			}
			if ($plain && ($mrus[$i] ?? 0) > 0) {
				$s->command('set link mru ' . $mrus[$i]);
			}
			if (($mrrus[$i] ?? 0) > 0) {
				$s->command('set link mrru ' . $mrrus[$i]);
			}
			$s->command('set auth authname ' . $q($username))->command('set auth password ' . $q($password));
			if ($type === 'modem') {
				$s->command('set modem device ' . $q($port))->command('set modem script DialPeer')->command('set modem idle-script Ringback')
					->command('set modem watch -cd')->command('set modem var $DialPrefix "DT"')
					->command('set modem var $Telephone ' . $q($ppp['phone'] ?? ''));
				if (isset($ppp['connect-timeout'])) {
					$s->command('set modem var $ConnectTimeout ' . $q($ppp['connect-timeout']));
				}
				if (isset($ppp['initstr'])) {
					$s->command('set modem var $InitString ' . $q($ppp['initstr']));
				}
				if (isset($ppp['simpin'])) {
					$s->command('set modem var $SimPin ' . $q($ppp['simpin']))->command('set modem var $PinWait ' . $q(($ppp['pin-wait'] ?? '') === '' ? '0' : $ppp['pin-wait']));
				}
				if (isset($ppp['apn'])) {
					$s->command('set modem var $APN ' . $q($ppp['apn']))->command('set modem var $APNum ' . $q(($ppp['apnum'] ?? '') === '' ? '1' : $ppp['apnum']));
				}
			}
			if ($type === 'pppoe') {
				$s->command('set pppoe service ' . $q(self::hostUniq($ppp['hostuniq'] ?? '') . ($ppp['provider'] ?? '')));
				if ($mtu > 1492) {
					$s->command("set pppoe max-payload $mtu");
				}
				$s->command('set pppoe iface ' . $port);
			}
			if ($type === 'l2tp' && ($ppp['secret'] ?? '') !== '') {
				$s->command('set l2tp secret ' . $q($ppp['secret']));
			}
			if ($type === 'pptp' || $type === 'l2tp') {
				$local = $this->localIps[$i] ?? '0.0.0.0';
				$peer = $this->peers[$i] ?? '';
				if (!filter_var($local, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !filter_var($peer, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
					throw new InvalidArgumentException("The $type link on $port needs resolved local and remote IPv4 addresses.");
				}
				$s->command("set $type self $local")->command("set $type peer $peer");
			}
			$s->command('open');
		}
		return $s->text();
	}

	/** The pinned Host-Uniq tag prefix of the PPPoE service name: `0x<hex>|`. */
	public static function hostUniq(string $value): string {
		if (preg_match('/\A0x[a-fA-F0-9]+\z/', $value) === 1) {
			return strtolower($value) . '|';
		}
		if (preg_match('/\A[a-zA-Z0-9]+\z/', $value) === 1) {
			return '0x' . bin2hex($value) . '|';
		}
		return '';
	}
}
