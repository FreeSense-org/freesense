<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

/** Where the per-host traffic sampler reads the cumulative byte counters of the live flows. */
interface HostCounterSource {
	/**
	 * One row per live flow. `sent` counts the bytes the source host sent to the destination host and `received` the bytes it got back,
	 * both cumulative since the flow began. `key` identifies the flow for as long as it lives.
	 *
	 * @return array{states:list<array{key:string,interface:string,source:string,destination:string,sent:int,received:int}>,truncated:bool}
	 */
	public function read(): array;
}
