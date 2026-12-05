<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/** The answer of a RADIUS server to an Access-Request: accepted or rejected, and the Class attributes that name groups. */
final readonly class RadiusReply {
	/**
	 * @param list<string> $classes the values of the Class attributes
	 * @param array{framed_ip?:string,framed_mask?:string,ciscoavpair?:list<string>} $attributes the reply attributes the OpenVPN
	 *        server applies (Framed-IP-Address, Framed-IP-Netmask, Cisco-AVPair), as the pinned radius_read_reply_attributes() read them
	 * @param list<array{int,string}> $raw every attribute as type and value, for callers that read others (captive portal)
	 */
	public function __construct(public bool $accepted, public array $classes, public array $attributes = [], public array $raw = [],
		/** @var ?array{state:string,prompt:string} set when the server answered with an Access-Challenge: neither accepted nor rejected yet */
		public ?array $challenge = null) {}

	/** Group names as the pinned page reads them: Class values split at semicolons, a leading `OU=` removed. @return list<string> */
	public function groups(): array {
		$groups = [];
		foreach ($this->classes as $class) {
			foreach (explode(';', $class) as $part) {
				$part = trim($part);
				if (strtolower(substr($part, 0, 3)) === 'ou=') $part = substr($part, 3);
				if ($part !== '') $groups[$part] = true;
			}
		}
		return array_map('strval', array_keys($groups));
	}
}
