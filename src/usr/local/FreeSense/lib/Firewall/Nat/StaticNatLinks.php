<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\WanAddress;
use InvalidArgumentException;

/** Close a static translation over two uniquely assigned IPv4 links. */
final readonly class StaticNatLinks {
	private const string FIELDS = 'self::if or self::device or self::enable or self::disabled or self::ipaddr or self::subnet or self::upstream4 or self::gateway';

	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): self {
		$input = [];
		foreach (['lan', 'wan'] as $role) {
			$link = InterfaceBinding::forRole($doc, $role);
			$input[$role . '_device'] = $link->device;
			$input[$role . '_cidr'] = implode('/', $link->configuredStaticIpv4());
		}
		WanAddress::validatedSettings($doc);
		return self::fromInput($input);
	}

	public static function fromInput(array $input): self {
		if (count($input) !== 4) throw new InvalidArgumentException('Expected two static IPv4 links.');
		foreach (['lan', 'wan'] as $role) {
			$device = $input[$role . '_device'] ?? null;
			$cidr = $input[$role . '_cidr'] ?? null;
			if (!is_string($device) || !InterfaceBinding::validDevice($device) || !is_string($cidr)) {
				throw new InvalidArgumentException('Expected a static interface binding for NAT.');
			}
			[$ip[$role], $bits[$role]] = LanAddress::parse($cidr);
			if ($bits[$role] === null) throw new InvalidArgumentException('NAT requires a static prefix.');
		}
		if ($input['lan_device'] === $input['wan_device']) throw new InvalidArgumentException('NAT requires separate WAN and LAN devices.');
		WanAddress::checkOverlap($ip['wan'], (int)$bits['wan'], $ip['lan'], (int)$bits['lan']);
		return new self($input);
	}

	public static function revisionInput(DOMDocument $doc): array {
		$result = [];
		$path = '/freesense/interfaces/*[self::lan or self::wan]/*[' . self::FIELDS . ']'
			. ' | /freesense/interfaces/*[not(self::lan or self::wan)]/*[self::if or self::device] | /freesense/gateways/defaultgw4';
		foreach ((new DOMXPath($doc))->query($path) as $field) {
			$result[] = [$field->parentNode->nodeName, $field->nodeName, $field->textContent];
		}
		return $result;
	}

	public function requireAssignments(DOMDocument $doc): void {
		if (self::fromDocument($doc)->input != $this->input) {
			throw new DomainException('The confirmed static NAT interface assignments have changed.');
		}
	}

	public function requireDevices(array $devices): void {
		foreach (['lan', 'wan'] as $role) {
			[$address, $prefix] = explode('/', $this->input[$role . '_cidr']);
			InterfaceBinding::requireStaticIpv4($devices, $this->input[$role . '_device'], $address, (int)$prefix);
		}
	}
}
