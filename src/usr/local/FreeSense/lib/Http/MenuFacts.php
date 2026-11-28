<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

/* What the menu needs to know about the appliance: named conditions of conditional entries and the assigned interfaces. */
interface MenuFacts {
	/** @param string $condition one of MenuCatalog::CONDITIONS */
	public function holds(string $condition): bool;

	/** @return list<array{id:string,label:string}> assigned interfaces in configuration order, as the menu shows them */
	public function interfaces(): array;
}
