<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Dhcp\AddressPool;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;
use stdClass;

/** Relationships between already typed fields. A package can select only registered checks. */
final class FormConditions {
	public static function register(mixed $checks, array $fields): array {
		if (!is_array($checks) || !array_is_list($checks) || count($checks) > 64) {
			throw new InvalidArgumentException('Expected a bounded list of field checks.');
		}
		$registered = [];
		foreach ($checks as $check) {
			if ($check instanceof stdClass) {
				$check = get_object_vars($check);
			}
			if (!is_array($check) || !is_string($check['field'] ?? null) || !is_string($check['other'] ?? null)
				|| $check['field'] === $check['other'] || !isset($fields[$check['field']], $fields[$check['other']])) {
				throw new InvalidArgumentException('A check must reference two different registered fields.');
			}
			$field = $fields[$check['field']];
			$other = $fields[$check['other']];
			$keys = ['kind', 'field', 'other'];
			switch ($check['kind'] ?? '') {
				case 'formatByChoice':
					$keys[] = 'formats';
					$formats = $check['formats'] ?? null;
					if ($formats instanceof stdClass) $formats = get_object_vars($formats);
					if ($field['type'] !== 'string' || $other['type'] !== 'enum' || !is_array($formats)
						|| count($formats) !== count($other['choices']) || array_diff($other['choices'],array_keys($formats))
						|| array_any($formats,static fn(mixed $format): bool => !is_string($format) || TextFormat::tryFrom($format) === null)) {
						throw new InvalidArgumentException('Each declared choice must select a registered text format.');
					}
					$check['formats'] = $formats;
					break;
				case 'ipSelectedFamily':
				case 'hostSelectedFamily':
					$format = $check['kind'] === 'hostSelectedFamily' ? 'networkHost' : 'ipHostOrNetwork';
					$ipFamily = ($field['format'] ?? null) === $format && ($other['choices'] ?? null) === ['ipv4','ipv6'];
					$udpFamily = $check['kind'] === 'ipSelectedFamily' && ($field['format'] ?? null) === 'routedHost' && ($other['choices'] ?? null) === ['udp','udp6'];
					if (($other['type'] ?? null) !== 'enum' || (!$ipFamily && !$udpFamily)) {
						throw new InvalidArgumentException('Select a numeric host or network and a declared IPv4 or IPv6 family.');
					}
					break;
				case 'ipv4EqualMapping':
					if (($field['format'] ?? null) !== 'ipv4Unicast' || ($other['format'] ?? null) !== 'ipv4UnicastSelector') {
						throw new InvalidArgumentException('Select an external address and an internal IPv4 mapping.');
					}
					break;
				case 'dnsHostDomain':
					if (!in_array($field['format'] ?? null, ['hostname','dnsDomain'], true) || ($other['format'] ?? null) !== 'dnsLabel') {
						throw new InvalidArgumentException('Select a DNS domain and a host label.');
					}
					break;
				case 'notBothEnabled':
					if ($field['type'] !== 'boolean' || $other['type'] !== 'boolean') {
						throw new InvalidArgumentException('Choose two Boolean settings for this check.');
					}
					break;
				case 'atLeastOne':
					if (!in_array($field['type'], ['list', 'string'], true) || $field['type'] !== $other['type']) {
						throw new InvalidArgumentException('Choose two text fields or two lists for the alternatives.');
					}
					break;
				case 'exactlyOne':
				case 'atMostOne':
				case 'requiredWith':
					break;
				case 'countWhen':
					$keys = [...$keys, 'equals', 'min', 'max'];
					if ($field['type'] !== 'list' || !in_array($other['type'], ['boolean', 'enum'], true)
						|| !array_key_exists('equals', $check) || !is_int($check['min'] ?? null) || !is_int($check['max'] ?? null)
						|| $check['min'] < ($field['minItems'] ?? 0) || $check['min'] > $check['max'] || $check['max'] > $field['maxItems']) {
						throw new InvalidArgumentException('A conditional list count requires valid item limits and a boolean or enum selector.');
					}
					ScalarInput::normalize($check['equals'], $other, false);
					break;
				case 'requiredWhen':
				case 'allowedWhen':
				case 'forbiddenWhen':
					$keys[] = 'equals';
					if (!array_key_exists('equals', $check) || !in_array($other['type'], ['boolean', 'string', 'integer', 'enum'], true)) {
						throw new InvalidArgumentException('Expected a typed condition value.');
					}
					ScalarInput::normalize($check['equals'], $other, false);
					break;
				case 'ordered':
					$keys[] = 'strict';
					if (array_key_exists('strict',$check) && !is_bool($check['strict'])) throw new InvalidArgumentException('The strict ordering flag must be boolean.');
					if ($field['type'] !== 'integer' || $other['type'] !== 'integer') {
						throw new InvalidArgumentException('Ordered fields must be integers.');
					}
					break;
				case 'translatedPortRange':
					$keys[] = 'end';
					$end = $check['end'] ?? null;
					if (!is_string($end) || in_array($end, [$check['field'], $check['other']], true)
						|| ($fields[$end]['type'] ?? null) !== 'integer' || $field['type'] !== 'integer' || $other['type'] !== 'integer') {
						throw new InvalidArgumentException('Port translation requires three separate numeric port fields.');
					}
					foreach ([$field, $other, $fields[$end]] as $port) {
						if ($port['min'] < 1 || $port['max'] > 65535) {
							throw new InvalidArgumentException('Port fields must be bounded from 1 through 65535.');
						}
					}
					break;
				case 'ipOrdered':
					$formats = ['ip', 'ipv4', 'ipv4Unicast', 'ipv6'];
					if ($field['type'] !== 'string' || $other['type'] !== 'string'
						|| !in_array($field['format'] ?? null, $formats, true) || !in_array($other['format'] ?? null, $formats, true)
						|| (($field['format'] === 'ipv6') !== ($other['format'] === 'ipv6')
							&& $field['format'] !== 'ip' && $other['format'] !== 'ip')) {
						throw new InvalidArgumentException('An IP range needs two host fields with a shared address family.');
					}
					break;
				case 'ipv4ReservationOn':
					$keys = [...$keys, 'cidr', 'first', 'last', 'occupied'];
					if (($field['format'] ?? null) !== 'ipv4Unicast' || $other['type'] !== 'revision' || !is_string($check['cidr'] ?? null)
						|| !array_key_exists('first', $check) || !array_key_exists('last', $check)
						|| ($check['first'] !== null && !is_string($check['first'])) || ($check['last'] !== null && !is_string($check['last']))
						|| !is_array($check['occupied'] ?? null) || !array_is_list($check['occupied']) || count($check['occupied']) > 256
						|| !array_all($check['occupied'], static fn($ip): bool => is_string($ip) && \FreeSense\Validation\TextFormat::Ipv4Unicast->accepts($ip))) {
						throw new InvalidArgumentException('A fixed address requires the reviewed LAN revision and pool boundaries.');
					}
					[$ip, $prefix] = LanAddress::parse($check['cidr']);
					if ($check['first'] !== null || $check['last'] !== null) { AddressPool::between($check['first'], $check['last'], $ip, $prefix); }
					break;
				case 'ipv4PoolOn':
					$keys[] = 'cidr';
					if ($field['type'] !== 'string' || $other['type'] !== 'string'
						|| ($field['format'] ?? null) !== 'ipv4Unicast' || ($other['format'] ?? null) !== 'ipv4Unicast'
						|| !is_string($check['cidr'] ?? null) || !str_contains($check['cidr'], '/')) {
						throw new InvalidArgumentException('An IPv4 pool requires two unicast hosts and a LAN interface CIDR.');
					}
					LanAddress::parse($check['cidr']);
					break;
				case 'ipv6DistinctLinks':
				case 'ipv6GatewayFor':
					$format = $check['kind'] === 'ipv6DistinctLinks' ? 'ipv6Routed64' : 'ipv6';
					if ($field['type'] !== 'string' || $other['type'] !== 'string'
						|| ($field['format'] ?? null) !== $format || ($other['format'] ?? null) !== 'ipv6Routed64') {
						throw new InvalidArgumentException('Static IPv6 checks require matching address and link fields.');
					}
					break;
				case 'ipv4GatewayFor':
					if ($field['type'] !== 'string' || $other['type'] !== 'string' ||
						($field['format'] ?? null) !== 'ipv4' || ($other['format'] ?? null) !== 'ipv4Cidr') {
						throw new InvalidArgumentException('Expected an IPv4 gateway and interface CIDR.');
					}
					break;
				default:
					throw new InvalidArgumentException('Unknown field check.');
			}
			if (array_diff(array_keys($check), $keys) !== []) {
				throw new InvalidArgumentException('Unexpected property on a field check.');
			}
			$registered[] = $check;
		}
		return $registered;
	}

	public static function errors(array $checks, array $values): array {
		$errors = [];
		foreach ($checks as $check) {
			$name = $check['field'];
			$other = $values[$check['other']] ?? null;
			$value = $values[$name] ?? null;
			if (($other === null && !in_array($check['kind'], ['atLeastOne', 'exactlyOne', 'allowedWhen'], true)) || isset($errors[$name])) {
				continue;
			}
			switch ($check['kind']) {
				case 'formatByChoice':
					if (is_string($value) && is_string($other) && isset($check['formats'][$other])
						&& !TextFormat::from($check['formats'][$other])->accepts($value)) {
						$errors[$name] = 'Enter a value matching the selected type.';
					}
					break;
				case 'hostSelectedFamily':
					$ip = is_string($value) ? IpLiteral::parse($value) : null;
					if ($ip !== null && $ip->version() !== ($other === 'ipv6' ? 6 : 4)) {
						$errors[$name] = 'The address must match the selected IP protocol.';
					}
					break;
				case 'ipSelectedFamily':
					if (is_string($value) && $value !== '' && IpLiteral::parse($value)?->version() !== (in_array($other,['ipv6','udp6'],true) ? 6 : 4)) {
						$errors[$name] = 'Choose an address matching the selected protocol.';
					}
					break;
				case 'ipv4EqualMapping':
					if (is_string($other) && is_string($value) && ($inside = IpLiteral::ipv4UnicastSelector($other)) !== null) {
						$outside = \FreeSense\Firewall\Nat\OneToOneMapping::external($value, $inside);
						if ($outside === null || $outside->overlaps($inside)) $errors[$name] = 'Choose the aligned start of a distinct external subnet of the same size.';
					}
					break;
				case 'dnsHostDomain':
					if (is_string($value) && !\FreeSense\Validation\TextFormat::Hostname->accepts($other . '.' . $value)) {
						$errors[$name] = 'The combined host and domain must fit one DNS name.';
					}
					break;
				case 'notBothEnabled':
					if ($value === true && $other === true) {
						$errors[$name] = 'Both settings cannot be selected together.';
					}
					break;
				case 'exactlyOne':
					if (($other === null) === ($value === null)) {
						$errors[$name] = 'Supply exactly one of these fields.';
					}
					break;
				case 'atMostOne':
					if ($other !== null && $value !== null) {
						$errors[$name] = 'Choose only one of these fields.';
					}
					break;
				case 'atLeastOne':
					if (in_array($value, [null, '', []], true) && in_array($other, [null, '', []], true)) {
						$errors[$name] = 'Supply at least one of these two fields.';
					}
					break;
				case 'requiredWith':
					if ($value === null || $value === '' || $value === []) {
						$errors[$name] = 'Enter this value when supplying the related field.';
					}
					break;
				case 'countWhen':
					if ($other === $check['equals'] && (count($value ?? []) < $check['min'] || count($value ?? []) > $check['max'])) {
						$errors[$name] = "Select between {$check['min']} and {$check['max']} items for this setting.";
					}
					break;
				case 'requiredWhen':
					if ($other === $check['equals'] && ($value === null || $value === '' || $value === [])) {
						$errors[$name] = 'This field is required for the selected setting.';
					}
					break;
				case 'allowedWhen':
					if ($other !== $check['equals'] && array_key_exists($name, $values)) {
						$errors[$name] = 'Omit this field for the selected setting.';
					}
					break;
				case 'forbiddenWhen':
					if ($other === $check['equals'] && array_key_exists($name, $values)) {
						$errors[$name] = 'Omit this field for the selected setting.';
					}
					break;
				case 'ordered':
					if ($value !== null && ($check['strict'] ?? false) && $value <= $other) {
						$errors[$name] = 'Enter a value greater than the other interval.';
					} elseif ($value !== null && $value < $other) {
						$errors[$name] = 'The end of the range must be at least the start.';
					}
					break;
				case 'translatedPortRange':
					if ($value !== null && isset($values[$check['end']]) && $values[$check['end']] >= $other) {
						try {
							PortForward::translatedEnd($other, $values[$check['end']], $value);
						} catch (InvalidArgumentException) {
							$errors[$name] = 'The translated range must end at or below port 65535.';
						}
					}
					break;
				case 'ipv6DistinctLinks':
					if ($value !== null && StaticIpv6::network(explode('/', $value)[0]) === StaticIpv6::network(explode('/', $other)[0])) {
						$errors[$name] = 'Use different /64 networks for LAN and WAN.';
					}
					break;
				case 'ipv6GatewayFor':
					if ($value !== null) {
						try {
							StaticIpv6::gatewayFor(explode('/', $other)[0], $value);
						} catch (InvalidArgumentException) {
							$errors[$name] = 'Choose another host on the WAN or a link-local gateway.';
						}
					}
					break;
				case 'ipv4GatewayFor':
					if ($value !== null) {
						[$address, $prefix] = explode('/', $other);
						try {
							WanAddress::checkGateway($address, $prefix, $value);
						} catch (InvalidArgumentException) {
							$errors[$name] = 'Choose a different usable gateway on the configured IPv4 link.';
						}
					}
					break;
				case 'ipv4ReservationOn':
					if ($value !== null) {
						[$ip, $prefix] = LanAddress::parse($check['cidr']);
						$pool = $check['first'] === null ? null : AddressPool::between($check['first'], $check['last'], $ip, $prefix);
						try {
							\FreeSense\Dhcp\StaticMappings::checkAddress($value, LanAddress::network($check['cidr']), [$ip, ...$check['occupied']], $pool);
						} catch (InvalidArgumentException $error) { $errors[$name] = $error->getMessage(); }
					}
					break;
				case 'ipOrdered':
					if ($value !== null && !IpLiteral::orderedHosts($other, $value)) {
						$errors[$name] = 'The ending IP must belong to the same family and follow or equal the starting IP.';
					}
					break;
				case 'ipv4PoolOn':
					if ($value !== null) {
						[$address, $prefix] = explode('/', $check['cidr']);
						try {
							AddressPool::between($other, $value, $address, $prefix);
						} catch (InvalidArgumentException $error) {
							$errors[$name] = $error->getMessage();
						}
					}
					break;
			}
		}
		return $errors;
	}
}
