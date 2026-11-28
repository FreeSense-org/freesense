<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

/** One packet filter state timeout in seconds. The value is the configuration element name without the "timeout" suffix. */
enum StateTimeout: string {
	case TcpFirst = 'tcpfirst';
	case TcpOpening = 'tcpopening';
	case TcpEstablished = 'tcpestablished';
	case TcpClosing = 'tcpclosing';
	case TcpFinWait = 'tcpfinwait';
	case TcpClosed = 'tcpclosed';
	case TcpTsDiff = 'tcptsdiff';
	case SctpFirst = 'sctpfirst';
	case SctpOpening = 'sctpopening';
	case SctpEstablished = 'sctpestablished';
	case SctpClosing = 'sctpclosing';
	case SctpClosed = 'sctpclosed';
	case UdpFirst = 'udpfirst';
	case UdpSingle = 'udpsingle';
	case UdpMultiple = 'udpmultiple';
	case IcmpFirst = 'icmpfirst';
	case IcmpError = 'icmperror';
	case OtherFirst = 'otherfirst';
	case OtherSingle = 'othersingle';
	case OtherMultiple = 'othermultiple';

	public const int MAX_SECONDS = 2147483647;

	/** The configuration element (and form field) of this timeout. */
	public function element(): string {
		return $this->value . 'timeout';
	}

	/** The packet filter name of the timeout, such as tcp.first. */
	public function native(): string {
		foreach (['tcp', 'sctp', 'udp', 'icmp', 'other'] as $protocol) {
			if (str_starts_with($this->value, $protocol)) {
				$name = substr($this->value, strlen($protocol));
				return $protocol . '.' . ($this === self::TcpTsDiff ? 'tsdiff' : $name);
			}
		}
		throw new \LogicException('Unknown state timeout.');
	}

	public function label(): string {
		[$protocol, $state] = explode('.', $this->native());
		$names = ['tcp' => 'TCP', 'sctp' => 'SCTP', 'udp' => 'UDP', 'icmp' => 'ICMP', 'other' => 'Other'];
		$states = ['tsdiff' => 'tsdiff', 'finwait' => 'FIN wait'];
		return $names[$protocol] . ' ' . ($states[$state] ?? $state);
	}

	/** The packet filter default in seconds, shown while the field is empty and the kernel cannot be asked. */
	public function packetFilterDefault(): int {
		return match ($this) {
			self::TcpFirst => 120, self::TcpOpening => 30, self::TcpEstablished => 86400, self::TcpClosing => 900,
			self::TcpFinWait => 45, self::TcpClosed => 90, self::TcpTsDiff => 30,
			self::SctpFirst => 120, self::SctpOpening => 30, self::SctpEstablished => 86400, self::SctpClosing => 900, self::SctpClosed => 90,
			self::UdpFirst => 60, self::UdpSingle => 30, self::UdpMultiple => 60,
			self::IcmpFirst => 20, self::IcmpError => 10,
			self::OtherFirst => 60, self::OtherSingle => 30, self::OtherMultiple => 60,
		};
	}
}
