<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use InvalidArgumentException;

/**
 * The file has settings 2.0 cannot apply, and either the operator did not choose to continue without them or some of them
 * cannot be left out. Nothing was changed.
 */
final class ImportRefused extends InvalidArgumentException {
	/** @param array<string,mixed> $report */
	public function __construct(public readonly array $report) {
		$required = count($report['required'] ?? []);
		parent::__construct($required > 0
			? "The import was refused: $required setting(s) cannot be left out, because the appliance would then allow more than before. "
				. 'Change them in the 1.2 configuration, save it again and retry.'
			: 'The import was refused: FreeSense 2.0 cannot apply ' . count($report['unsupported']) . ' setting(s) of this file.');
	}
}
