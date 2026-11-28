<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** The internal prefix supplies the equal-sized external mapping in either direction. */
final readonly class OneToOneMapping {
	private function __construct(public array $fields, public IpLiteral $internal, public IpLiteral $external) {}

	public static function external(string $address, IpLiteral $inside): ?IpLiteral {
		return TextFormat::Ipv4Unicast->accepts($address)
			? IpLiteral::ipv4UnicastSelector($address . '/' . ($inside->prefix ?? 32)) : null;
	}

	public static function fromFields(array $fields): self {
		if (array_diff(array_keys($fields), ['id','enabled','external','internal','destination','description'])) {
			throw new InvalidField('mappings', 'A 1:1 mapping contains an unknown setting.');
		}
		$id = $fields['id'] ?? null;
		if (!is_string($id) || !TextFormat::Identifier128->accepts($id)) throw new InvalidField('id', 'Choose a valid mapping ID.');
		if (!is_bool($fields['enabled'] ?? null)) throw new InvalidField('enabled', 'Choose whether the mapping is enabled.');
		$internal = is_string($fields['internal'] ?? null) ? IpLiteral::ipv4UnicastSelector($fields['internal']) : null;
		if ($internal === null) throw new InvalidField('internal', 'Enter a unicast IPv4 host or an aligned subnet.');
		$external = is_string($fields['external'] ?? null) ? self::external($fields['external'], $internal) : null;
		if ($external === null) throw new InvalidField('external', 'Enter the first unicast IPv4 address of an equally sized external subnet.');
		if ($internal->overlaps($external)) throw new InvalidField('external', 'The external and internal ranges must be distinct.');
		$destination = $fields['destination'] ?? null;
		if ($destination !== 'any') {
			$remote = is_string($destination) ? IpLiteral::ipv4UnicastSelector($destination) : null;
			if ($remote === null) throw new InvalidField('destination', 'Choose any or a unicast IPv4 host or aligned subnet.');
			$destination = $remote->selector();
		}
		$result = ['id'=>$id,'enabled'=>$fields['enabled'],'external'=>$fields['external'],'internal'=>$internal->selector(),'destination'=>$destination];
		if (array_key_exists('description', $fields)) {
			$description = $fields['description'];
			if (!is_string($description) || $description === '' || strlen($description) > 64 || !TextFormat::PrintableLine->accepts($description)) {
				throw new InvalidField('description', 'Use one line of up to 64 bytes.');
			}
			$result['description'] = $description;
		}
		return new self($result, $internal, $external);
	}

	public function requireLinks(StaticNatLinks $links): void {
		$lanCidr = $links->input['lan_cidr'];
		$lan = IpLiteral::parse(LanAddress::network($lanCidr));
		[$router] = explode('/', $lanCidr);
		$inside = $this->internal;
		if (!$inside->overlaps($lan) || ($inside->prefix ?? 32) < $lan->prefix || $inside->overlaps(IpLiteral::parse($router))
			|| (($inside->prefix ?? 32) === 32 && !LanAddress::isHostOnNetwork($inside->selector(), $lan->selector()))) {
			throw new InvalidField('internal', 'Use a host or range on the assigned LAN that excludes the firewall.');
		}
		$wan = $links->input['wan_cidr'];
		[$address] = explode('/', $wan);
		$external = $this->external;
		if ($external->overlaps($lan) || (($external->prefix ?? 32) < 32 && $external->overlaps(IpLiteral::parse($address)))
			|| (($external->prefix ?? 32) === 32 && $external->overlaps(IpLiteral::parse(LanAddress::network($wan)))
				&& !LanAddress::isHostOnNetwork($external->selector(), LanAddress::network($wan)))) {
			throw new InvalidField('external', 'Choose a routed external block or a usable WAN host address.');
		}
	}
}
