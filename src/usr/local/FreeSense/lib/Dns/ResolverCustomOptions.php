<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Validation\InvalidField;

/**
 * The pinned "Custom options" of the resolver. Unbound reads keywords anywhere on a line, and several directives load files or
 * code or move its sockets, so the text is read as tokens the way Unbound reads it and only the listed directives are accepted.
 * The configuration is written from those tokens, never from the submitted text.
 */
final class ResolverCustomOptions {
	public const int MAX_BYTES = 65536;
	private const array CLAUSES = ['server', 'forward-zone', 'stub-zone', 'view'];
	/** Directives with more than one value. */
	private const array VALUES = ['local-zone' => 2, 'access-control' => 2, 'access-control-view' => 2, 'access-control-tag' => 2,
		'access-control-tag-action' => 3, 'access-control-tag-data' => 3, 'local-zone-tag' => 2, 'local-zone-override' => 3, 'response-ip' => 2,
		'response-ip-tag' => 2, 'response-ip-data' => 2, 'ratelimit-for-domain' => 2, 'ratelimit-below-domain' => 2, 'wait-limit-netblock' => 2,
		'wait-limit-cookie-netblock' => 2];
	private const string SERVER = '/\A(?:local-(?:zone|data|data-ptr|zone-tag|zone-override)|access-control(?:-view|-tag|-tag-action|-tag-data)?'
		. '|response-ip(?:-tag|-data)?|define-tag|private-(?:address|domain)|domain-insecure|do-not-query-(?:address|localhost)'
		. '|(?:msg|rrset|infra|key|ratelimit|ip-ratelimit)-cache-(?:size|slabs)|infra-cache-[a-z-]+|infra-(?:host-ttl|keep-probing)|neg-cache-size'
		. '|so-(?:rcvbuf|sndbuf|reuseport)|num-(?:threads|queries-per-thread)|outgoing-(?:range|port-permit|port-avoid|num-tcp)|incoming-num-tcp'
		. '|harden-[a-z0-9-]+|qname-minimisation(?:-strict)?|cache-(?:min|max)(?:-negative)?-ttl|serve-[a-z-]+|prefetch(?:-key)?|rrset-roundrobin'
		. '|minimal-responses|(?:ip-)?ratelimit(?:-[a-z0-9-]+)?|wait-limit[a-z-]*|delay-close|discard-timeout|(?:unblock|insecure)-lan-zones'
		. '|val-(?:permissive-mode|clean-additional|log-level|bogus-ttl|sig-skew-min|sig-skew-max|max-restart)|log-(?:queries|replies|tag-queryreply'
		. '|servfail|local-actions|time-ascii)|verbosity|statistics-(?:interval|cumulative)|extended-statistics|do-(?:ip4|ip6|udp|tcp|nat64)'
		. '|tcp-[a-z-]+|edns-[a-z0-9-]+|max-udp-size|msg-buffer-size|jostle-timeout|unwanted-reply-threshold|use-caps-for-id|caps-exempt'
		. '|prefer-ip[46]|hide-[a-z0-9-]+|deny-any|aggressive-nsec|fast-server-(?:permil|num)|root-key-sentinel|target-fetch-policy|ignore-cd-flag'
		. '|ip-(?:freebind|transparent|dscp)|dns64-(?:prefix|synthall|ignore-aaaa)|nat64-prefix|answer-cookie)\z/';
	private const array ZONE = [
		'forward-zone' => '/\A(?:name|forward-(?:addr|host|first|tls-upstream|ssl-upstream|no-cache|tcp-upstream))\z/',
		'stub-zone' => '/\A(?:name|stub-(?:addr|host|prime|first|tls-upstream|ssl-upstream|no-cache|tcp-upstream))\z/',
		'view' => '/\A(?:name|view-first|local-zone|local-data|local-data-ptr|response-ip|response-ip-data)\z/',
	];

	/** @return array<int,string> the configuration lines of the accepted text, server directives first */
	public static function lines(string $text): array {
		$fail = static fn(string $message): InvalidField => new InvalidField('customOptions', $message);
		if (strlen($text) > self::MAX_BYTES || preg_match('/[^\x09\x0a\x0d\x20-\x7e]/', $text) === 1) {
			throw $fail('Custom options must be plain ASCII text of at most 64 KiB.');
		}
		$server = $other = [];
		$clause = 'server';
		foreach (preg_split('/\r?\n|\r/', $text) as $number => $line) {
			$at = 'Line ' . ($number + 1) . ': ';
			$tokens = [];
			$rest = ltrim($line);
			while ($rest !== '' && $rest[0] !== '#') {
				if (preg_match('/\A("[^"]*"|\'[^\']*\'|[^\s"\'#;]+)(?=\s|#|\z)/', $rest, $match) !== 1) {
					throw $fail($at . 'unfinished quotes or an unsupported character.');
				}
				$tokens[] = $match[1];
				$rest = ltrim(substr($rest, strlen($match[1])));
			}
			for ($i = 0; $i < count($tokens);) {
				$token = $tokens[$i++];
				if (preg_match('/\A([a-z0-9-]+):\z/', $token, $match) !== 1) {
					throw $fail($at . "\"$token\" is not a directive.");
				}
				$name = $match[1];
				if (in_array($name, self::CLAUSES, true)) {
					$clause = $name;
					if ($name !== 'server') {
						$other[] = "$name:";
					}
					continue;
				}
				if (!preg_match($clause === 'server' ? self::SERVER : self::ZONE[$clause], $name)) {
					throw $fail($at . "\"$name\" is not allowed here. Directives that load files or code, change sockets or belong to FreeSense are refused.");
				}
				$values = array_slice($tokens, $i, self::VALUES[$name] ?? 1);
				if (count($values) !== (self::VALUES[$name] ?? 1)) {
					throw $fail($at . "\"$name\" is missing a value.");
				}
				foreach ($values as $value) {
					// An unquoted word that Unbound could read as another directive is refused.
					if ($value[0] !== '"' && $value[0] !== "'" && (stripos($value, 'include') !== false || preg_match('/\A[a-z0-9-]+:\z/i', $value) === 1)) {
						throw $fail($at . "\"$name\" has a value that reads as a directive.");
					}
				}
				$i += count($values);
				$directive = "  $name: " . implode(' ', $values);
				if ($clause === 'server') {
					$server[] = $directive;
				} else {
					$other[] = $directive;
				}
			}
		}
		return [...($server === [] ? [] : ['server:', ...$server]), ...$other];
	}
}
