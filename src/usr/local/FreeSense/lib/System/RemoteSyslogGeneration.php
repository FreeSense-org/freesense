<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DomainException;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use InvalidArgumentException;

/** A closed approval contains canonical choices and the exact local address/device selected for forwarding. */
final readonly class RemoteSyslogGeneration {
	public string $id;
	private function __construct(public RemoteSyslog $settings, public ?array $binding) {
		$this->id = hash('sha256',json_encode($this->record(),JSON_THROW_ON_ERROR));
	}

	public static function off(): self {
		return new self(RemoteSyslog::fromFields(['enable'=>false,'servers'=>[],'sourceip'=>'','ipproto'=>'ipv4','contents'=>[]]),null);
	}

	public static function review(RemoteSyslog $settings,array $live): self {
		$address = $settings->enable && $settings->contents ? $settings->sourceAddress($live) : null;
		if ($address === null) return new self($settings,null);
		$matches = [];
		foreach ($live[str_contains($address,':') ? 'ipv6' : 'ipv4'] ?? [] as $id=>$row) {
			[$role] = explode('/',$id,2);
			if ($row['address'] === $address && ($role === $settings->sourceip || $address === $settings->sourceip)) {
				$matches[] = ['role'=>$role,'device'=>$row['device'],'address'=>$address];
			}
		}
		if (count($matches) !== 1) throw new DomainException('The selected remote logging source no longer has one device owner.');
		return new self($settings,$matches[0]);
	}

	public function record(): array { return ['settings'=>get_object_vars($this->settings),'binding'=>$this->binding]; }

	public static function fromRecord(mixed $record): self {
		if (!is_array($record) || array_keys($record)!==['settings','binding'] || !is_array($record['settings'])) throw new InvalidArgumentException('Invalid remote logging approval.');
		$settings = RemoteSyslog::fromFields($record['settings']);
		$binding = $record['binding'];
		if ($binding !== null && (!is_array($binding) || array_keys($binding)!==['role','device','address']
			|| !is_string($binding['role']) || !is_string($binding['device']) || !is_string($binding['address'])
			|| !IpLiteral::parse($binding['address'])?->isBindHost()
			|| !($binding['role'] === 'lo0' && $binding['device'] === 'lo0' && in_array($binding['address'],['127.0.0.1','::1'],true)
				|| InterfaceBinding::validRole($binding['role']) && InterfaceBinding::validDevice($binding['device'])))) {
			throw new InvalidArgumentException('Invalid remote logging source approval.');
		}
		$value = new self($settings,$binding);
		$rebuilt = self::review($settings,$value->bindings());
		if ($rebuilt->record() !== $record) throw new InvalidArgumentException('The remote logging approval is not canonical.');
		return $rebuilt;
	}

	private function bindings(): array {
		if ($this->binding === null) return [];
		$row = $this->binding;
		return [str_contains($row['address'],':') ? 'ipv6' : 'ipv4'=>[$row['role'].'/'.$row['address']=>$row]];
	}

	public function policy(): SyslogForwarding { return SyslogForwarding::forSettings($this->settings,$this->bindings()); }
	public function requireLive(array $bindings): void {
		if (self::review($this->settings,$bindings)->id !== $this->id) throw new DomainException('The confirmed remote logging source changed. Review and apply it again.');
	}
}
