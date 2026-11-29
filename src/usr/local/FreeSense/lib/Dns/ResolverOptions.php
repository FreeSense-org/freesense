<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

final class ResolverOptions {
	public const string HARDEN_REQUIRES_DNSSEC = 'Enable DNSSEC Support in General Settings before enabling Harden DNSSEC Data.';
	public const string MANUAL_ACCESS = 'disable_auto_added_access_control';
	public const array DNSSEC = [
		'prefetchkey' => 'prefetch-key', 'dnssecstripped' => 'harden-dnssec-stripped', 'aggressivensec' => 'aggressive-nsec',
	];
	public const array DIRECTIVES = [
		'hideidentity' => 'hide-identity', 'hideversion' => 'hide-version',
		'prefetch' => 'prefetch', 'dnsrecordcache' => 'serve-expired',
	];

	/** Saved XML names also name the fields in the AJAX request. */
	public const array TUNING = [
		'cache_min_ttl' => ['Minimum cache TTL (seconds)', 0, null],
		'cache_max_ttl' => ['Maximum cache TTL (seconds)', 86400, null],
		'msgcachesize' => ['Message cache size (MiB)', '4', ['4','10','20','50','100','250','512']],
		'incoming_num_tcp' => ['Incoming TCP buffers per thread', '10', ['0','10','20','30','50']],
		'outgoing_num_tcp' => ['Outgoing TCP buffers per thread', '10', ['0','10','20','30','50']],
		'num_queries_per_thread' => ['Queries per thread', '4096', ['512','1024','2048','4096']],
		'jostle_timeout' => ['Jostle timeout (ms)', '200', ['100','200','500','1000']],
		'infra_host_ttl' => ['Infrastructure host cache lifetime (seconds)', '900', ['60','120','300','600','900']],
		'infra_cache_numhosts' => ['Infrastructure hosts to cache', '10000', ['1000','5000','10000','20000','50000','100000','200000']],
		'unwanted_reply_threshold' => ['Unwanted reply threshold', 'disabled', ['disabled','5000000','10000000','20000000','40000000','50000000']],
		'log_verbosity' => ['Log Level', '1', ['0','1','2','3','4','5']],
	];

	/** The pinned choices of Log Level. */
	public const array LOG_LEVELS = ['0' => 'Level 0: No logging', '1' => 'Level 1: Basic operational information',
		'2' => 'Level 2: Detailed operational information', '3' => 'Level 3: Query level information',
		'4' => 'Level 4: Algorithm level information', '5' => 'Level 5: Client identification for cache misses'];

	public static function parse(string $key, string $text): bool|string|int {
		if (($key === self::MANUAL_ACCESS || isset((self::DIRECTIVES + self::DNSSEC)[$key])) && $text === '') {
			return true;
		}
		if (isset(self::TUNING[$key]) && self::TUNING[$key][2] === null
			&& preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $text) && (int)$text <= 2147483647) {
			return (int)$text;
		}
		if (isset(self::TUNING[$key][2]) && in_array($text, self::TUNING[$key][2], true)) {
			return $text;
		}
		throw new InvalidArgumentException('Invalid advanced resolver option.');
	}

	public static function checkTtls(array $options): void {
		if (($options['cache_min_ttl'] ?? 0) > ($options['cache_max_ttl'] ?? 86400)) {
			throw new InvalidArgumentException('Maximum cache TTL must be at least the minimum.');
		}
	}

	public static function lines(array $options, bool $dnssec = false): array {
		$lines = [];
		$directives = $dnssec ? self::DIRECTIVES + self::DNSSEC : self::DIRECTIVES;
		foreach ($directives as $key => $directive) {
			$lines[] = '  ' . $directive . ': ' . (isset($options[$key]) ? 'yes' : 'no');
		}
		foreach (self::TUNING as $key => [, $default]) {
			$value = $options[$key] ?? $default;
			if ($key === 'msgcachesize') {
				$lines[] = "  msg-cache-size: {$value}m";
				$lines[] = '  rrset-cache-size: ' . (2 * (int)$value) . 'm';
			} elseif ($key === 'log_verbosity') {
				$lines[] = "  verbosity: $value";
			} else {
				$lines[] = '  ' . str_replace('_', '-', $key) . ': ' . ($value === 'disabled' ? '0' : $value);
			}
		}
		return $lines;
	}

	public static function snapshot(DOMDocument $doc): array {
		$flags = ResolverSettings::fromDocument($doc)->options;
		$values = [];
		foreach (self::DIRECTIVES as $key => $directive) {
			$values[$key] = isset($flags[$key]);
		}
		$revisionFields = $values;
		foreach (self::DNSSEC as $key => $directive) {
			$values[$key] = isset($flags[$key]);
			if ($values[$key]) $revisionFields[$key] = true;
		}
		$values[self::MANUAL_ACCESS] = isset($flags[self::MANUAL_ACCESS]);
		if ($values[self::MANUAL_ACCESS]) $revisionFields[self::MANUAL_ACCESS] = true;
		foreach (self::TUNING as $key => [, $default]) {
			$values[$key] = $flags[$key] ?? $default;
			if ($values[$key] !== $default) $revisionFields[$key] = $values[$key];
		}
		return $values + ['revision' => hash('sha256', json_encode($revisionFields, JSON_THROW_ON_ERROR))];
	}

	public static function replace(DOMDocument $doc, array $input): array {
		$current = self::snapshot($doc);
		if (!hash_equals($current['revision'], $input['revision'])) {
			throw new DomainException('The advanced resolver settings changed.');
		}
		unset($current['revision'], $input['revision']);
		$changes = [];
		foreach ($input as $key => $value) {
			if (!array_key_exists($key, $current)) {
				throw new InvalidArgumentException('Unknown resolver setting.');
			}
			if (is_bool($current[$key])) {
				if (!is_bool($value)) throw new InvalidArgumentException('Choose a Boolean resolver setting.');
			} elseif ((!is_int($value) && !is_string($value)) || self::parse($key, (string)$value) !== $value) {
				throw new InvalidArgumentException('Choose a supported resolver setting.');
			}
			if ($current[$key] !== $value) $changes[$key] = $value;
		}
		if (($changes['dnssecstripped'] ?? false) && !ResolverSettings::fromDocument($doc)->dnssec) {
			throw new \FreeSense\Validation\InvalidField('dnssecstripped', self::HARDEN_REQUIRES_DNSSEC);
		}
		self::checkTtls($changes + $current);
		if ($changes !== []) {
			$section = (new DOMXPath($doc))->query('/freesense/unbound')->item(0)
				?? $doc->documentElement->appendChild($doc->createElement('unbound'));
			foreach (XmlFields::elements($section) as $node) {
				if (array_key_exists($node->tagName, $changes)) $node->remove();
			}
			foreach ($changes as $key => $value) {
				$default = self::TUNING[$key][1] ?? false;
				if ($value !== $default) {
					$section->appendChild($doc->createElement($key, is_bool($value) ? '' : (string)$value));
				}
			}
		}
		return self::snapshot($doc);
	}
}
