<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use InvalidArgumentException;

/** Render UDP forwarding actions only. The System syslog owner supplies its local logging policy and sockets. */
final readonly class SyslogForwarding {
	private const string SEPARATE =
		'bgpd,charon,dhclient,dhcp6c,dhcpd,dhcrelay,dnsmasq,dpinger,filterdns,filterlog,hostapd,igmpproxy,ipsec_starter,kea-dhcp4,kea-dhcp6,unbound,kea2fib6,kea2unbound,l2tps,miniupnpd,named,ntp,ntpd,ntpdate,openvpn,ospf6d,ospfd,poes,radvd,routed,watchfrr,zebra';
	private const string RESET = "!*\n+*\n:*\n";
	private function __construct(public string $config, public array $bindArgs) {}

	public static function forSettings(RemoteSyslog $settings, array $bindings, ?string $defaultLevel = null): self {
		if (!$settings->enable || !$settings->contents) return new self('', []);
		if ($defaultLevel !== null && !in_array($defaultLevel,['*','debug','info','notice','warning','err','crit','alert','emerg'],true)) {
			throw new InvalidArgumentException('Invalid System log severity.');
		}
		$address = $settings->sourceAddress($bindings);
		$args = $address === null ? [] : (str_contains($address,':') ? ['-6','-b','['.$address.']'] : ['-4','-b',$address]);
		$targets = array_map(static fn(string $server): string => '@' . SyslogTarget::parse($server)->value(true), $settings->servers);
		$level = $defaultLevel ?? '*';
		$system = $defaultLevel ?? 'notice';
		$exclude = '!-' . self::SEPARATE;
		$groups = [
			'all'=>[['!*','*.'.$level]],
			'system'=>
				[
				[
				$exclude,"*.emerg;*.$system;kern.debug;lpr.info;mail.crit;news.err;local0.none;local3.none;local4.none;local7.none;security.*;auth.info;authpriv.info;daemon.$system"]],
			'filter'=>[['!filterlog','*.*']],
			'resolver'=>[['!dnsmasq,named,filterdns','*.'.$level],['!unbound','*.*']],
			'dhcp'=>[['!dhcpd,dhcrelay,dhclient,dhcp6c,dhcpleases,dhcpleases6,kea2fib6,kea2unbound,kea-dhcp4,kea-dhcp6','*.'.$level]],
			'ppp'=>[['!ppp','*.'.$level],["!*\n:msg, startswith, \"if_pppoe: \"",'*.'.$level]],
			'auth'=>[['!*','auth.*;authpriv.*']],
			'portalauth'=>[['!logportalauth','*.*']],
			'vpn'=>[['!poes,l2tps','*.'.$level],['!charon,ipsec_starter,openvpn','*.*'],[$exclude,'local3.'.$level]],
			'dpinger'=>[['!dpinger','*.'.$level]],
			'hostapd'=>[['!hostapd','*.'.$level]],
			'routing'=>[['!radvd','*.'.($defaultLevel ?? 'err')],['!routed,zebra,ospfd,ospf6d,bgpd,watchfrr,miniupnpd,igmpproxy','*.'.$level]],
			'ntpd'=>[['!ntp,ntpd,ntpdate','*.'.$level]],
		];
		$config = self::RESET;
		foreach ($settings->contents as $category) {
			foreach ($groups[$category] as [$selector,$facility]) {
				$config .= ":*\n" . $selector . "\n";
				foreach ($targets as $target) $config .= $facility . "\t" . $target . "\n";
			}
		}
		return new self($config . self::RESET, $args);
	}
}
