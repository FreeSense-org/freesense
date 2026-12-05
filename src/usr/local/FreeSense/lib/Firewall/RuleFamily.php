<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Network\IpLiteral;

/** PF address family for a single filter rule. */
enum RuleFamily: string {
	case Ipv4 = 'inet';
	case Ipv6 = 'inet6';

	public function accepts(mixed $value): bool {
		if ($value === 'any' || InterfaceSelectors::stored($value) || InterfaceSelectors::native($value)) {
			return true;
		}
		if (InterfaceSelectors::ruleOnly($value)) {
			return !(InterfaceSelectors::ipv4Only($value) && $this === self::Ipv6);
		}
		if (is_string($value) && str_starts_with($value, '@')) {
			return AddressAliases::validName(substr($value, 1));
		}
		$address = is_string($value) ? IpLiteral::parse($value) : null;
		return $address?->version() === ($this === self::Ipv4 ? 4 : 6)
			&& ($address->prefix === null || $address->isNetwork());
	}
}
