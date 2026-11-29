<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal;

use DOMNode;

/** The text of the first direct child of a configuration record, empty when absent. */
final class XmlText {
	public static function of(DOMNode $record, string $name): string {
		foreach ($record->childNodes as $child) {
			if ($child->nodeName === $name) return $child->textContent;
		}
		return '';
	}
}
