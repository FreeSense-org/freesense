<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Gateways\GatewayMonitorSettings;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Validation\InvalidField;

final class RouteGateway {
	public const int MAX_WEIGHT = 30;

	public static function weight(mixed $weight): int {
		if (!is_int($weight) || $weight < 1 || $weight > self::MAX_WEIGHT) throw new InvalidField('weight','Choose a gateway weight between 1 and 30.');
		return $weight;
	}

	public static function validName(string $name): bool {
		return AliasGraph::validName($name) && !in_array(strtolower($name), ['wan4','wan6'], true);
	}

	public static function validAddress(string $address): bool {
		$literal = IpLiteral::parse($address);
		return $literal !== null && $literal->prefix === null && ($literal->isIpv4Unicast() || $literal->isIpv6Gateway());
	}

	public static function row(array $input): array {
		$monitoring = array_intersect_key($input, array_flip(GatewayMonitorSettings::KEYS));
		$protocol = $input['ipprotocol'] ?? null;
		$weight = self::weight(array_key_exists('weight',$input) ? $input['weight'] : 1);
		$nonlocal = $input['nonlocal'] ?? false;
		if (!is_bool($nonlocal)) throw new InvalidField('nonlocal','Choose whether the next hop may be outside the interface subnet.');
		unset($input['weight'],$input['ipprotocol'],$input['nonlocal']);
		$input = array_diff_key($input, $monitoring);
		$required = ['id','enabled','name','role','address'];
		$common = StaticRouting::rowFields($input, $required);
		if (!is_string($input['name']) || !self::validName($input['name'])) {
			throw new InvalidField('name', 'Choose an available gateway name of 1-31 letters, digits or underscores.');
		}

		if (!is_string($input['role']) || !InterfaceBinding::validRole($input['role'])) {
			throw new InvalidField('role', 'Choose an assigned interface.');
		}
		if (!is_string($input['address']) || !self::validAddress($input['address'])) {
			throw new InvalidField('address', 'Enter a unicast IPv4 or IPv6 next hop. The selected interface supplies the IPv6 scope.');
		}
		$address = inet_ntop(inet_pton($input['address']));
		// The family is derived from the address and is not stored; a caller that names it must agree.
		if ($protocol !== null && $protocol !== (str_contains($address,':') ? 'inet6' : 'inet')) {
			throw new InvalidField('ipprotocol', 'The address family must match the gateway address.');
		}
		return ['id'=>$input['id'],'name'=>$input['name'],'role'=>$input['role'],'address'=>$address]
			+ $common + GatewayMonitorSettings::row($monitoring, $address) + ($weight === 1 ? [] : ['weight'=>$weight]) + ($nonlocal ? ['nonlocal'=>true] : []);
	}
}
