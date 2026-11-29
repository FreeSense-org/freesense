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
 * The guard reads the saved LAN rules: an enabled IPv4 pass rule on the LAN for TCP (or TCP/UDP, or any protocol) that either
 * names no destination port or covers the listener port, whose destination can be the firewall itself, and which no earlier
 * block of everything from the LAN to that port comes before. `$confirmed` answers whether the saved policy is the confirmed one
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
		$address = trim((string)$path->evaluate('string(/freesense/interfaces/lan/ipaddr)'));
		$self = ['any', 'self', 'address:lan', $address];
		foreach ($path->query('/freesense/firewall/rule') as $rule) {
			$protocol = $rule->getAttribute('protocol');
			$action = $rule->getAttribute('action');
			if (!in_array($action, ['pass', 'block', 'reject'], true) || $rule->getAttribute('enabled') !== 'true'
				|| !in_array($rule->getAttribute('traffic'), ['', 'transit'], true) || ($rule->getAttribute('interface') ?: 'lan') !== 'lan'
				|| !in_array($protocol, ['', 'any', 'tcp', 'tcp/udp'], true) || $rule->getAttribute('family') === 'inet6'
				|| $rule->getAttribute('destination_not') === 'true') continue;
			$from = $rule->getAttribute('destination_port');
			// A port alias is not resolved here; only numeric ports prove the listener stays reachable.
			if ($rule->hasAttribute('destination_port_alias')) continue;
			if ($from !== '' && !((int)$from <= $port && $port <= (int)($rule->getAttribute('destination_port_end') ?: $from))) continue;
			$destination = $rule->getAttribute('destination');
			if ($action === 'pass') {
				// An address alias or the LAN network may contain the firewall; a single other address does not.
				if (in_array($destination, $self, true) || str_starts_with($destination, '@') || $destination === 'network:lan') return true;
				continue;
			}
			if (in_array($destination, $self, true) && in_array($rule->getAttribute('source'), ['any', 'network:lan'], true)
				&& $rule->getAttribute('source_not') !== 'true' && !$rule->hasAttribute('source_port') && !$rule->hasAttribute('tagged')) return false;
		}
		return false;
	}
}
