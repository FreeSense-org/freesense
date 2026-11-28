<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** A driver tuning knob under dev.<driver>.<unit>; choice controls apply live (sysctl), numeric ones through loader.conf at boot. */
enum TuningControl: string {
	case FlowControl = 'fc';
	case InterruptModeration = 'aim';
	case TxAbdicate = 'tx_abdicate';
	case Queues = 'queues';
	case ReceiveDescriptors = 'rxds';
	case TransmitDescriptors = 'txds';

	/** Drivers whose adaptive interrupt moderation has a low-latency mode (2). */
	public const LOW_LATENCY_DRIVERS = ['em', 'igb', 'lem', 'igc'];

	public function label(): string {
		return match ($this) {
			self::FlowControl => 'Flow control',
			self::InterruptModeration => 'Interrupt moderation',
			self::TxAbdicate => 'TX abdicate',
			self::Queues => 'Queues',
			self::ReceiveDescriptors => 'Receive descriptors',
			self::TransmitDescriptors => 'Transmit descriptors',
		};
	}

	/** The sysctl node below dev.<driver>.<unit>. */
	public function mib(): string {
		return match ($this) {
			self::FlowControl => 'fc',
			self::InterruptModeration => 'enable_aim',
			self::TxAbdicate => 'iflib.tx_abdicate',
			self::Queues => 'iflib.override_nrxqs',
			self::ReceiveDescriptors => 'iflib.override_nrxds',
			self::TransmitDescriptors => 'iflib.override_ntxds',
		};
	}

	/** choice, count or descriptors. */
	public function kind(): string {
		return match ($this) {
			self::FlowControl, self::InterruptModeration, self::TxAbdicate => 'choice',
			self::Queues => 'count',
			self::ReceiveDescriptors, self::TransmitDescriptors => 'descriptors',
		};
	}

	/** live (sysctl) or boot (loader.conf, needs a reboot). */
	public function apply(): string {
		return $this->kind() === 'choice' ? 'live' : 'boot';
	}

	public function needsReboot(): bool {
		return $this->apply() === 'boot';
	}

	/** @return array<string,string> value => label; empty for numeric controls */
	public function choices(string $driver): array {
		return match ($this) {
			self::FlowControl => ['0' => 'Off', '1' => 'Receive pause only', '2' => 'Transmit pause only', '3' => 'Receive and transmit pause'],
			self::InterruptModeration => ['0' => 'Off (fixed interrupt rate)', '1' => 'On']
				+ (in_array($driver, self::LOW_LATENCY_DRIVERS, true) ? ['2' => 'On, low latency'] : []),
			self::TxAbdicate => ['0' => 'Off', '1' => 'On'],
			default => [],
		};
	}
}
