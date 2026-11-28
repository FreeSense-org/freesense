<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Network\Routing\RouteTableFilter;

/** The row limit choices shared by the packet filter list pages, the same presets as Diagnostics > Routes. */
final class PfListLimit {
	public const int DEFAULT = 100;

	public static function schema(): array {
		return [
			'limit' => ['type' => 'integer', 'min' => 1, 'max' => 1000, 'default' => self::DEFAULT, 'required' => false],
			'allRows' => ['type' => 'boolean', 'default' => false, 'required' => false],
		];
	}

	public static function descriptor(): array {
		return ['presets' => RouteTableFilter::PRESETS, 'allLimit' => RouteTableFilter::ALL_ROWS_LIMIT];
	}

	public static function resolve(array $values): int {
		return $values['allRows'] ? RouteTableFilter::ALL_ROWS_LIMIT : $values['limit'];
	}
}
