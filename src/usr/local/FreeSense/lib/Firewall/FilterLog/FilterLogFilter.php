<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use FreeSense\Http\ScalarInput;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;

/** Normalize the same declared filters for console fixtures, HTTP clients and the browser. */
final readonly class FilterLogFilter {
	public const int MAX_ROWS = 500;
	private function __construct(private string $action, private ?string $device, private string $protocol,
		private string $search, private string $direction, private ?IpLiteral $source, private ?IpLiteral $destination,
		private ?int $sourcePort, private ?int $destinationPort, private ?int $tracker, private string $time, private string $tcpFlags, public int $limit) {}

	public static function schema(array $roles, int $defaultLimit = 50): array {
		$choice = ['type'=>'enum','required'=>false,'default'=>'all'];
		$address = ['type'=>'string','required'=>false,'format'=>TextFormat::IpHostOrNetwork->value,'maxBytes'=>49];
		$port = ['type'=>'integer','required'=>false,'min'=>0,'max'=>65535];
		return ['action'=>$choice + ['choices'=>['all','pass','block']], 'interface'=>$choice + ['choices'=>['all', ...array_keys($roles)]],
			'protocol'=>$choice + ['choices'=>['all','tcp','udp','icmp','icmpv6','sctp','esp','ah','gre','other']],
			'direction'=>$choice + ['choices'=>['all','in','out']],
			'source'=>$address, 'destination'=>$address,
			'sourcePort'=>$port, 'destinationPort'=>$port,
			'tracker'=>['type'=>'integer','required'=>false,'min'=>0,'max'=>4294967295],
			'tcpFlags'=>['type'=>'string','required'=>false,'format'=>TextFormat::TcpFlags->value,'maxBytes'=>8],
			'time'=>['type'=>'string','required'=>false,'format'=>TextFormat::StateSearch->value,'maxBytes'=>40],
			'filter'=>['type'=>'string','required'=>false,'format'=>TextFormat::StateSearch->value,'maxBytes'=>100],
			'limit'=>['type'=>'integer','required'=>false,'default'=>$defaultLimit,'min'=>1,'max'=>self::MAX_ROWS]];
	}

	public static function fromInput(array $input, array $roles = [], int $defaultLimit = 50): self {
		$values = ScalarInput::query($input, self::schema($roles,$defaultLimit));
		return new self($values['action'], $roles[$values['interface']] ?? null, $values['protocol'], strtolower($values['filter'] ?? ''),
			$values['direction'], IpLiteral::parse($values['source'] ?? ''),
			IpLiteral::parse($values['destination'] ?? ''), $values['sourcePort'] ?? null, $values['destinationPort'] ?? null,
			$values['tracker'] ?? null, strtolower($values['time'] ?? ''), strtoupper($values['tcpFlags'] ?? ''), $values['limit']);
	}

	public function matches(array $row, array $endpoints): bool {
		if (($this->action !== 'all' && $this->action !== $row['action']) || ($this->device !== null && $this->device !== $row['interface'])
			|| ($this->protocol !== 'all' && ($this->protocol === 'other' ? !ctype_digit($row['protocol']) : $this->protocol !== $row['protocol']))) {
			return false;
		}
		if (($this->direction !== 'all' && $this->direction !== $row['direction'])
			|| ($this->tcpFlags !== '' && strspn($this->tcpFlags, $endpoints['tcpFlags']) !== strlen($this->tcpFlags))
			|| ($this->tracker !== null && (string)$this->tracker !== $row['tracker'])
			|| ($this->time !== '' && !str_contains(strtolower($row['time']), $this->time))
			|| ($this->sourcePort !== null && $this->sourcePort !== $endpoints['sourcePort'])
			|| ($this->destinationPort !== null && $this->destinationPort !== $endpoints['destinationPort'])
			|| ($this->source !== null && !$this->source->overlaps($endpoints['source']))
			|| ($this->destination !== null && !$this->destination->overlaps($endpoints['destination']))) {
			return false;
		}
		if ($this->search === '') {
			return true;
		}
		foreach (['source','destination','action','direction','protocol','interface','reason','tracker','rule','time'] as $name) {
			if (str_contains(strtolower((string)$row[$name]), $this->search)) {
				return true;
			}
		}
		return str_contains($row['family'] === 'inet6' ? 'ipv6' : 'ipv4', $this->search);
	}
}
