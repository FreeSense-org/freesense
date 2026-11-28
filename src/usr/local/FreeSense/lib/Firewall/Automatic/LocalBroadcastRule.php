<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\BroadcastLinks;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/** A local UDP broadcast received on one internal link or relayed from another. */
final readonly class LocalBroadcastRule {
	public const array TRAFFIC = ['broadcast-in', 'broadcast-out'];
	public const string DIRECTED = 'link-broadcast';
	public const string LIMITED = '255.255.255.255';

	private function __construct(public string $traffic, public string $interface) {}

	public static function fromFields(array $rule, RuleFamily $family, ?PortRange $port, int $number): self {
		$in = $rule['traffic'] === 'broadcast-in';
		$role = $rule['interface'] ?? null;
		$source = $rule['source'] ?? null;
		if (!is_string($role) || !InterfaceBinding::validInternalRole($role)) {
			throw new InvalidArgumentException("Rule $number requires an internal broadcast interface.");
		}
		if ($in ? $source !== 'link' : (!is_string($source) || !InterfaceBinding::validInternalRole($source) || $source === $role)) {
			throw new InvalidArgumentException("Rule $number must receive from its own link or send from a different internal source link.");
		}
		$target = $rule['destination'] ?? null;
		if ($target !== self::DIRECTED && !($in && $target === self::LIMITED)) {
			throw new InvalidArgumentException("Rule $number requires its link broadcast destination. Receiving also supports limited broadcast.");
		}
		if ($family !== RuleFamily::Ipv4 || ($rule['protocol'] ?? null) !== 'udp' || $port === null || $port->first !== $port->last) {
			throw new InvalidArgumentException("Rule $number requires IPv4 UDP and a single broadcast destination port.");
		}
		return new self($rule['traffic'], $role);
	}

	public function render(PolicyRule $rule, BroadcastLinks $links): string {
		$in = $this->traffic === 'broadcast-in';
		$direction = $in ? 'in' : 'out';
		$source = $links->network($in ? $this->interface : $rule->source);
		$destination = $rule->destination === self::DIRECTED ? $links->directed($this->interface) : self::LIMITED;
		$action = $rule->action === 'pass' ? 'pass' : 'block drop';
		$log = $rule->log ? ' log' : '';
		$device = $links->device($this->interface);
		$label = 'fs12_bcast_' . $this->interface;
		if (!$in) {
			// The apply digest covers native text. Bind roles and devices even when a source subnet stays the same.
			$binding = implode("\0", [$rule->source, $links->device($rule->source), $this->interface, $device]);
			$label = 'fs12_bcast_' . substr($this->interface, 0, 16) . '_' . substr(hash('sha256', $binding), 0, 32);
		}
		return "$action $direction$log quick on $device inet proto udp from $source"
			. ($rule->sourcePort?->render() ?? '') . " to $destination" . $rule->destinationPort->render()
			. " no state label \"$label\"";
	}
}
