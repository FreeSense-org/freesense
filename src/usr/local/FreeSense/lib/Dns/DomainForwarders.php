<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Group ordered upstreams by normalized DNS suffix. The resolver chooses the longest matching suffix. */
final class DomainForwarders {
	public const int MAX_ZONES = 128;

	public static function read(DOMElement $node): array {
		$fields = [];
		foreach (XmlFields::elements($node) as $field) {
			if (!in_array($field->tagName, ['domain', 'ip', 'descr', 'forward_tls_upstream', 'tls_hostname'], true) || isset($fields[$field->tagName])) {
				throw new InvalidArgumentException('Unexpected or repeated field in a DNS forwarding zone.');
			}
			$fields[$field->tagName] = XmlFields::text($field);
		}
		$name = strtolower($fields['domain'] ?? '');
		if (!TextFormat::Hostname->accepts($name)) {
			throw new InvalidArgumentException('Choose a DNS suffix for the forwarding zone.');
		}
		$name = rtrim($name, '.');
		[$host, $port] = array_pad(explode('@', $fields['ip'] ?? '', 2), 2, null);
		$ip = IpLiteral::parse($host);
		if (!TextFormat::DnsUpstream->accepts($host)
			|| ($port !== null && (!preg_match('/\A[1-9][0-9]{0,4}\z/', $port) || (int)$port > 65535))) {
			throw new InvalidArgumentException('Choose a unicast IPv4 or routed IPv6 upstream and an optional port from 1 to 65535.');
		}
		$tls = isset($fields['forward_tls_upstream']);
		$identity = strtolower($fields['tls_hostname'] ?? '');
		if (($tls && $fields['forward_tls_upstream'] !== '') || ($identity !== '' && (!$tls || !TextFormat::Hostname->accepts($identity)))) {
			throw new InvalidArgumentException('Choose TLS and a valid certificate hostname, or leave the hostname empty.');
		}
		$description = $fields['descr'] ?? '';
		return ['domain' => $name, 'address' => $ip->selector(), 'port' => $port === null ? null : (int)$port,
			'tls' => $tls, 'hostname' => rtrim($identity, '.'), 'description' => $description];
	}

	public static function append(array &$zones, DOMElement $node): void {
		self::add($zones, self::read($node));
	}

	public static function add(array &$zones, array $record): void {
		$name = $record['domain'];
		if ((!isset($zones[$name]) && count($zones) >= self::MAX_ZONES) || count($zones[$name]['servers'] ?? []) >= ResolverSettings::MAX_FORWARDERS) {
			throw new InvalidArgumentException('Choose up to 128 forwarding zones and four distinct upstreams per zone.');
		}
		$zones[$name]['tls'] = ($zones[$name]['tls'] ?? false) || $record['tls'];
		$zones[$name]['servers'][] = ['host' => $record['address'], 'port' => $record['port'], 'identity' => $record['hostname']];
	}

	/** Determine default ports after all rows are known. TLS applies to every upstream in a zone. */
	public static function resolve(array $zones): array {
		foreach ($zones as $name => $zone) {
			$addresses = [];
			foreach ($zone['servers'] as $server) {
				$port = $server['port'] ?? ($zone['tls'] ? 853 : 53);
				$endpoint = $server['host'] . ($port === 53 && !$zone['tls'] ? '' : "@$port");
				if (isset($addresses[$endpoint])) {
					throw new InvalidArgumentException('Choose distinct DNS endpoints within a forwarding zone.');
				}
				$addresses[$endpoint] = $endpoint . ($server['identity'] === '' ? '' : '#' . $server['identity']);
			}
			$zones[$name]['servers'] = array_values($addresses);
		}
		return $zones;
	}
}
