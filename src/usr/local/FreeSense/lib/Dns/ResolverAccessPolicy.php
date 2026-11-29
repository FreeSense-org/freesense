<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Network\IpLiteral;
use RuntimeException;

/** Longest-prefix matching belongs to Unbound. Each exact prefix is emitted once. */
final class ResolverAccessPolicy {
	private const string PREFIX = '  access-control: ';
	private const string CONTEXT = '  # fs-resolver-access-base ';

	private static function binding(array $lines): string {
		sort($lines,SORT_STRING);
		return hash('sha256',implode("\n",$lines));
	}

	private static function lines(array $rules): array {
		$output = [];
		foreach ($rules as $prefix=>$action) $output[] = self::PREFIX . $prefix . ' ' . $action;
		return $output;
	}

	/** Keep Unbound's implicit loopback exception from overriding a broader explicit operator rule. */
	private static function loopbackAction(string $prefix, array $custom): string {
		$loopback = IpLiteral::parse($prefix);
		$best = -1;
		$action = 'refuse';
		foreach ($custom as $network=>$choice) {
			$rule = IpLiteral::parse($network);
			if ($rule->prefix <= $loopback->prefix && $rule->prefix > $best && $rule->overlaps($loopback)) {
				$best = $rule->prefix;
				$action = $choice;
			}
		}
		return $action;
	}

	/** @param list<string> $networks the automatically allowed networks (ResolverClientNetworks) */
	public static function append(array &$lines, array $custom, bool $manual, array $networks, bool $ipv6, bool $lo6): void {
		$base = ['0.0.0.0/0'=>'refuse'];
		if ($ipv6) $base['::/0'] = 'refuse';
		if ($manual) {
			// Override implicit Unbound localhost permissions when automatic access is disabled.
			$base['127.0.0.0/8'] = 'refuse';
			if ($ipv6) $base['::1/128'] = 'refuse';
		} else {
			$base['127.0.0.1/32'] = 'allow';
			if ($lo6) $base['::1/128'] = 'allow';
			foreach ($networks as $network) $base[$network] = 'allow';
		}
		$lines[] = self::CONTEXT . self::binding(self::lines($base));
		if ($manual) {
			$base['127.0.0.0/8'] = self::loopbackAction('127.0.0.0/8',$custom);
			if ($ipv6) $base['::1/128'] = self::loopbackAction('::1/128',$custom);
		}
		array_push($lines,...self::lines(array_replace($base,$custom)));
	}

	/** Keep every non-ACL setting and the identity of the automatic ACLs during ACL-only apply. */
	public static function environment(string $config): array {
		$other = $rules = [];
		$binding = null;
		foreach (explode("\n",$config) as $line) {
			if (str_starts_with($line,self::PREFIX)) $rules[] = $line;
			elseif (str_starts_with($line,self::CONTEXT)) {
				$value = substr($line,strlen(self::CONTEXT));
				if ($binding !== null || !preg_match('/\A[a-f0-9]{64}\z/',$value)) throw new RuntimeException('Invalid confirmed access policy context.');
				$binding = $value;
			} else $other[] = $line;
		}
		// Already running fresh-install configurations predate the explicit context marker.
		return [$other,$binding ?? self::binding($rules)];
	}
}
