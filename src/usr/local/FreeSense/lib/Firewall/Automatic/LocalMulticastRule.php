<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use InvalidArgumentException;

/** A direction on an internal interface for a locally received or generated multicast datagram. */
final readonly class LocalMulticastRule {
	public const array TRAFFIC = ['transit', 'local-in', 'local-out'];

	private function __construct(public string $traffic, public string $interface) {}

	public static function fromFields(array $rule, RuleFamily $family, ?PortRange $destinationPort, int $number): ?self {
		$traffic = array_key_exists('traffic', $rule) ? $rule['traffic'] : 'transit';
		if ($traffic === 'transit') {
			return null;
		}
		if (!in_array($traffic, self::TRAFFIC, true)) {
			throw new InvalidArgumentException("Rule $number requires a valid traffic direction.");
		}
		$interface = $rule['interface'] ?? null;
		if (!is_string($interface) || !InterfaceBinding::validInternalRole($interface)) {
			throw new InvalidArgumentException("Rule $number requires an internal LAN or OPT interface.");
		}
		if (($rule['source'] ?? null) !== ($traffic === 'local-in' ? 'link' : 'interface')) {
			throw new InvalidArgumentException("Rule $number requires a source selector matching its local direction.");
		}
		$group = is_string($rule['destination'] ?? null) ? IpLiteral::parse($rule['destination']) : null;
		if ($group === null || !$group->isLinkLocalMulticast() || $group->version() !== ($family === RuleFamily::Ipv4 ? 4 : 6)) {
			throw new InvalidArgumentException("Rule $number requires an exact link-local multicast group of its selected family.");
		}
		if (($rule['protocol'] ?? null) !== 'udp' || $destinationPort === null || $destinationPort->first !== $destinationPort->last) {
			throw new InvalidArgumentException("Rule $number requires UDP and one multicast destination port.");
		}
		return new self($traffic, $interface);
	}

	public function render(PolicyRule $rule, MulticastLinks $links): string {
		$device = $links->device($this->interface);
		$in = $this->traffic === 'local-in';
		$source = $in ? ($rule->family === RuleFamily::Ipv4 ? $links->network($this->interface) : 'fe80::/10') : "($device)";
		$direction = $in ? 'in' : 'out';
		$action = $rule->action === 'pass' ? 'pass' : 'block drop';
		$log = $rule->log ? ' log' : '';
		return "$action $direction$log quick on $device {$rule->family->value} proto udp from $source"
			. ($rule->sourcePort?->render() ?? '') . " to {$rule->destination}" . $rule->destinationPort->render()
			. " no state label \"fs12_local_{$this->interface}\"";
	}
}
