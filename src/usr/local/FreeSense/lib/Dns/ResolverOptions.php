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

	/**
	 * Query name minimisation is on unless this 2.0 element turns it off. 1.2 had it off whenever its element was absent, so
	 * the importer writes this one for such a configuration.
	 */
	public const string QNAME_OFF = 'qname-minimisation-off';

	/** Flags added after the first set: they enter the revision only when they differ from their default. */
	public const array PRIVACY = ['qname-minimisation' => 'qname-minimisation', 'qname-minimisation-strict' => 'qname-minimisation-strict',
		'use_caps' => 'use-caps-for-id'];
	public const string NO_HOST_ENTRIES = 'disable_auto_added_host_entries';
	public const array EDNS_SIZES = ['auto' => 'Automatic', '512' => '512: IPv4 Minimum', '1220' => '1220: NSD IPv6 EDNS Minimum',
		'1232' => '1232: IPv6 Minimum', '1432' => '1432: 1500 Byte MTU', '1480' => '1480: NSD IPv4 EDNS Minimum', '4096' => '4096: Unbound Default'];
	public const string NAT64_PREFIX = '64:ff9b::/96';

	/** Saved XML names also name the fields in the AJAX request. */
	public const array TUNING = [
		'cache_min_ttl' => ['Minimum cache TTL (seconds)', 0, null],
		'cache_max_ttl' => ['Maximum cache TTL (seconds)', 86400, null],
		'msgcachesize' => ['Message cache size (MiB)', '4', ['4','10','20','50','100','250','512']],
		'incoming_num_tcp' => ['Incoming TCP buffers per thread', '10', ['0','10','20','30','40','50']],
		'outgoing_num_tcp' => ['Outgoing TCP buffers per thread', '10', ['0','10','20','30','40','50']],
		'num_queries_per_thread' => ['Queries per thread', '4096', ['512','1024','2048','4096']],
		'jostle_timeout' => ['Jostle timeout (ms)', '200', ['100','200','500','1000']],
		'infra_host_ttl' => ['Infrastructure host cache lifetime (seconds)', '900', ['60','120','300','600','900']],
		'infra_cache_numhosts' => ['Infrastructure hosts to cache', '10000', ['1000','5000','10000','20000','50000','100000','200000']],
		'unwanted_reply_threshold' => ['Unwanted reply threshold', 'disabled', ['disabled','5000000','10000000','20000000','40000000','50000000']],
		'log_verbosity' => ['Log Level', '1', ['0','1','2','3','4','5']],
		'sock_queue_timeout' => ['Drop Old UDP Queries (seconds)', 0, null],
		'edns_buffer_size' => ['EDNS Buffer Size', 'auto', ['auto','512','1220','1232','1432','1480','4096']],
		'infra_keep_probing' => ['Keep Probing', 'enabled', ['enabled','disabled']],
	];

	/** The pinned choices of Log Level. */
	public const array LOG_LEVELS = ['0' => 'Level 0: No logging', '1' => 'Level 1: Basic operational information',
		'2' => 'Level 2: Detailed operational information', '3' => 'Level 3: Query level information',
		'4' => 'Level 4: Algorithm level information', '5' => 'Level 5: Client identification for cache misses'];

	public static function parse(string $key, string $text): bool|string|int {
		if (self::isFlag($key) && $text === '') {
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

	public static function isFlag(string $key): bool {
		return $key === self::MANUAL_ACCESS || $key === self::NO_HOST_ENTRIES || $key === self::QNAME_OFF || isset((self::DIRECTIVES + self::PRIVACY + self::DNSSEC)[$key]);
	}

	/** The pinned `dns64` record: enable, prefix and allow_dns64_for_localhost. */
	public static function dns64(\DOMElement $node): array {
		$values = ['enable' => false, 'prefix' => '', 'localhost' => false];
		foreach (XmlFields::elements($node) as $child) {
			match ($child->tagName) {
				'enable' => $values['enable'] = true,
				'allow_dns64_for_localhost' => $values['localhost'] = true,
				'prefix' => $values['prefix'] = self::prefix(XmlFields::text($child)),
				default => throw new InvalidArgumentException('Unsupported DNS64 setting.'),
			};
		}
		return $values;
	}

	private static function prefix(string $value): string {
		if ($value === '') {
			return '';
		}
		$network = \FreeSense\Network\IpLiteral::parse($value);
		if ($network?->version() !== 6 || !in_array($network->prefix, [32, 40, 48, 56, 64, 96], true) || !$network->isNetwork()) {
			throw new \FreeSense\Validation\InvalidField('dns64_prefix', 'The DNS64 prefix is invalid.');
		}
		return strtolower($value);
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
		foreach (self::PRIVACY as $key => $directive) {
			// Strict mode needs query name minimisation.
			$on = match ($key) {
				'qname-minimisation' => !isset($options[self::QNAME_OFF]),
				'qname-minimisation-strict' => isset($options[$key]) && !isset($options[self::QNAME_OFF]),
				default => isset($options[$key]),
			};
			$lines[] = '  ' . $directive . ': ' . ($on ? 'yes' : 'no');
		}
		foreach (self::TUNING as $key => [, $default]) {
			$value = $options[$key] ?? $default;
			if ($key === 'msgcachesize') {
				$lines[] = "  msg-cache-size: {$value}m";
				$lines[] = '  rrset-cache-size: ' . (2 * (int)$value) . 'm';
			} elseif ($key === 'infra_keep_probing') {
				$lines[] = '  infra-keep-probing: ' . ($value === 'enabled' ? 'yes' : 'no');
			} elseif ($key === 'edns_buffer_size') {
				// "Automatic" keeps Unbound's own size.
				if ($value !== 'auto') $lines[] = "  edns-buffer-size: $value";
			} elseif ($key === 'sock_queue_timeout') {
				if ($value > 0) $lines[] = "  sock-queue-timeout: $value";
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
		foreach ([self::MANUAL_ACCESS, self::NO_HOST_ENTRIES, ...array_keys(self::PRIVACY)] as $key) {
			$default = $key === 'qname-minimisation';
			$values[$key] = $default ? !isset($flags[self::QNAME_OFF]) : isset($flags[$key]);
			if ($values[$key] !== $default) $revisionFields[$key] = $values[$key];
		}
		$dns64 = ResolverSettings::fromDocument($doc)->dns64 ?? ['enable' => false, 'prefix' => '', 'localhost' => false];
		$values += ['dns64_enable' => $dns64['enable'], 'dns64_prefix' => $dns64['prefix'], 'allow_dns64_for_localhost' => $dns64['localhost']];
		if ($dns64['enable'] || $dns64['prefix'] !== '' || $dns64['localhost']) $revisionFields['dns64'] = $dns64;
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
		$dns64 = array_intersect_key($input, ['dns64_enable' => true, 'dns64_prefix' => true, 'allow_dns64_for_localhost' => true]);
		$input = array_diff_key($input, $dns64);
		$before = array_intersect_key($current, $dns64);
		$current = array_diff_key($current, ['dns64_enable' => true, 'dns64_prefix' => true, 'allow_dns64_for_localhost' => true]);
		if ($dns64 !== [] && $dns64 !== $before) {
			self::replaceDns64($doc, $dns64 + $before + ['dns64_enable' => false, 'dns64_prefix' => '', 'allow_dns64_for_localhost' => false]);
		}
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
				if (array_key_exists($node->tagName === self::QNAME_OFF ? 'qname-minimisation' : $node->tagName, $changes)) $node->remove();
			}
			foreach ($changes as $key => $value) {
				if ($key === 'qname-minimisation') {
					$section->appendChild($doc->createElement($value ? $key : self::QNAME_OFF));
					continue;
				}
				$default = self::TUNING[$key][1] ?? false;
				if ($value !== $default) {
					$section->appendChild($doc->createElement($key, is_bool($value) ? '' : (string)$value));
				}
			}
		}
		return self::snapshot($doc);
	}

	private static function replaceDns64(DOMDocument $doc, array $values): void {
		$prefix = self::prefix(trim($values['dns64_prefix']));
		$section = (new DOMXPath($doc))->query('/freesense/unbound')->item(0)
			?? $doc->documentElement->appendChild($doc->createElement('unbound'));
		foreach (XmlFields::elements($section) as $node) {
			if ($node->tagName === 'dns64') $node->remove();
		}
		if (!$values['dns64_enable'] && $prefix === '' && !$values['allow_dns64_for_localhost']) return;
		$record = $section->appendChild($doc->createElement('dns64'));
		if ($values['dns64_enable']) $record->appendChild($doc->createElement('enable'));
		if ($prefix !== '') $record->appendChild($doc->createElement('prefix', $prefix));
		if ($values['allow_dns64_for_localhost']) $record->appendChild($doc->createElement('allow_dns64_for_localhost'));
	}
}
