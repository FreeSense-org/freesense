<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Nat\OutboundNat;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The PPPoE server and L2TP server part of automatic and hybrid outbound NAT (pinned filter_nat_rules_automatic_tonathosts():
 * the client address ranges of enabled PPPoE servers and of the L2TP server are translated to the WAN address, like the LAN).
 * Pure: the input array is the journaled form, translation() the PF text. Absent when no server is enabled, so goldens without
 * a PPP server stay unchanged.
 */
final readonly class PppServerPolicy {
	public const int MAX_NETWORKS = 17;

	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		if (!in_array(OutboundNat::mode($doc), ['automatic', 'hybrid'], true)) {
			return null;
		}
		$device = InterfaceBinding::diagnosticAssignments($doc)['wan'] ?? null;
		if (!is_string($device) || !InterfaceBinding::validDevice($device)) {
			return null;
		}
		$path = new DOMXPath($doc);
		$networks = [];
		$add = static function (DOMElement $server, string $prefixName) use ($path, &$networks): void {
			$remote = trim($path->evaluate('string(remoteip)', $server));
			$prefix = trim($path->evaluate("string($prefixName)", $server));
			if ($path->evaluate('string(mode)', $server) !== 'server' || !ctype_digit($prefix) || (int)$prefix < 1 || (int)$prefix > 32
				|| filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
				return;
			}
			$networks[self::network($remote, (int)$prefix)] = true;
		};
		foreach ($path->query('/freesense/pppoes/pppoe') as $server) {
			$add($server, 'pppoe_subnet');
		}
		foreach ($path->query('/freesense/l2tp') as $server) {
			$add($server, 'l2tp_subnet');
		}
		return $networks === [] ? null : self::fromInput(['device' => $device, 'networks' => array_slice(array_keys($networks), 0, self::MAX_NETWORKS)]);
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_keys($input) !== ['device', 'networks'] || !is_string($input['device']) || !InterfaceBinding::validDevice($input['device'])
			|| !is_array($input['networks']) || !array_is_list($input['networks']) || $input['networks'] === [] || count($input['networks']) > self::MAX_NETWORKS) {
			throw new InvalidArgumentException('Invalid saved PPP server outbound NAT.');
		}
		foreach ($input['networks'] as $network) {
			$parts = is_string($network) ? explode('/', $network) : [];
			if (count($parts) !== 2 || filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || !ctype_digit($parts[1])
				|| (int)$parts[1] < 1 || (int)$parts[1] > 32 || self::network($parts[0], (int)$parts[1]) !== $network) {
				throw new InvalidArgumentException('Invalid saved PPP server network.');
			}
		}
		return new self($input);
	}

	private static function network(string $ip, int $prefix): string {
		return long2ip(ip2long($ip) & (-1 << (32 - $prefix))) . '/' . $prefix;
	}

	public function translation(): string {
		$device = $this->input['device'];
		$text = '';
		foreach ($this->input['networks'] as $network) {
			$text .= "nat on $device inet from $network to any -> ($device) port 1024:65535\n";
		}
		return $text;
	}
}
