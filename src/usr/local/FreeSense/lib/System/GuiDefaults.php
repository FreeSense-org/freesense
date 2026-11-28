<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** System-wide defaults for how list pages behave. Each flag keeps its pinned `system/webgui` element name. */
final readonly class GuiDefaults {
	/** Wire name => [config element, label]. */
	public const array FLAGS = [
		'interfaces_sort' => ['interfacessort', 'Interfaces Sort'],
		'require_state_filter' => ['requirestatefilter', 'Require State Filter'],
		'require_firewall_interface' => ['requirefirewallinterface', 'Require Firewall Interface'],
		'row_order_dragging' => ['roworderdragging', 'Disable dragging'],
	];

	public function __construct(public bool $interfacesSort = false, public bool $requireStateFilter = false,
		public bool $requireFirewallInterface = false, public bool $disableRowDragging = false) {}

	/** @param array<string,bool> $flags keyed by wire name */
	public static function fromFlags(array $flags): self {
		return new self($flags['interfaces_sort'] ?? false, $flags['require_state_filter'] ?? false,
			$flags['require_firewall_interface'] ?? false, $flags['row_order_dragging'] ?? false);
	}

	public function flags(): array {
		return ['interfaces_sort' => $this->interfacesSort, 'require_state_filter' => $this->requireStateFilter,
			'require_firewall_interface' => $this->requireFirewallInterface, 'row_order_dragging' => $this->disableRowDragging];
	}
}
