<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Admin;

use Closure;
use DOMDocument;
use DOMXPath;
use Throwable;

/**
 * Decision D1a-4: the anti-lockout rule may only be disabled while another rule keeps the webConfigurator reachable.
 * The guard reads the saved LAN rules: an enabled pass rule on the LAN for TCP (or TCP/UDP, or any protocol) that either
 * names no destination port or covers the listener port. `$confirmed` answers whether the saved policy is the confirmed one
 * (the firewall journal); the default treats the saved policy as confirmed so a host without a journal can still refuse.
 */
final readonly class AntiLockoutGuard {
	/** @param Closure(DOMDocument): bool $confirmed */
	public function __construct(private ?Closure $confirmed = null) {}

	public function permitsManagement(DOMDocument $document): bool {
		if ($this->confirmed !== null) {
			try {
				if (!($this->confirmed)($document)) return false;
			} catch (Throwable) {
				return false;
			}
		}
		$port = AdminAccessConfig::listenerPort($document);
		$path = new DOMXPath($document);
		foreach ($path->query('/freesense/filter/rule') as $rule) {
			$field = static fn(string $name): string => trim((string)$path->evaluate('string(' . $name . ')', $rule));
			$protocol = $field('protocol');
			if ($field('type') !== 'pass' || $field('interface') !== 'lan' || $path->evaluate('boolean(disabled)', $rule)
				|| !in_array($protocol, ['', 'tcp', 'tcp/udp'], true) || $field('ipprotocol') === 'inet6') continue;
			$destinationPort = $field('destination/port');
			if ($destinationPort === '' || self::covers($destinationPort, $port)) return true;
		}
		return false;
	}

	private static function covers(string $spec, int $port): bool {
		foreach (explode(',', $spec) as $part) {
			[$from, $to] = array_pad(explode(':', trim($part), 2), 2, null);
			if (ctype_digit($from) && ($to === null || ctype_digit($to)) && (int)$from <= $port && $port <= (int)($to ?? $from)) return true;
		}
		return false;
	}
}
