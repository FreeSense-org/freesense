<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

final class StaticRoute {
	/** Keep the full prefix length for single hosts so RIB identity always means an exact prefix. */
	public static function destination(string $input): ?string {
		$ip = IpLiteral::parse($input);
		if ($ip === null || $ip->prefix === 0 || ($ip->prefix !== null && !$ip->isNetwork())) {
			return null;
		}
		if ($ip->version() === 4) {
			if (!IpLiteral::ipv4UnicastSelector($input) || $ip->overlaps(IpLiteral::parse('169.254.0.0/16'))) return null;
		} elseif (!$ip->isRoutedIpv6() || ($ip->prefix !== null && $ip->prefix < ($ip->overlaps(IpLiteral::parse('fc00::/7')) ? 7 : 3))) {
			return null;
		}
		$packed = inet_pton(explode('/', $input, 2)[0]);
		return inet_ntop($packed) . '/' . ($ip->prefix ?? strlen($packed) * 8);
	}

	public static function validGateway(string $value): bool {
		return DynamicGateway::builtinId($value) || TextFormat::Identifier128->accepts($value);
	}

	public static function row(array $input): array {
		$required = ['id','enabled','destination','gateway'];
		$common = StaticRouting::rowFields($input, $required);
		$destination = is_string($input['destination']) ? self::destination($input['destination']) : null;
		if ($destination === null) throw new InvalidField('destination', 'Enter a unicast host or aligned destination prefix outside the local and default ranges.');
		$gateway = $input['gateway'];
		if (!is_string($gateway) || !self::validGateway($gateway)) {
			throw new InvalidField('gateway', 'Select a configured gateway.');
		}
		return ['id'=>$input['id'],'destination'=>$destination,'gateway'=>$gateway] + $common;
	}
}
