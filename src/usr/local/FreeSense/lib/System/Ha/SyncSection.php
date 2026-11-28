<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/**
 * One pinned "Synchronize ..." switch of System > High Availability Sync and the configuration elements it carries.
 * A part is [parent element, element name]: the parent is '' for a child of the document root, otherwise the name of a
 * root child. Applying a part replaces every element of that name under the parent. A switch without parts belongs to
 * a feature this release does not have: the pinned flag is kept in the configuration but nothing is sent for it.
 */
final readonly class SyncSection {
	/** @param list<array{0:string,1:string}> $parts */
	public function __construct(public string $flag, public string $label, public string $caption, public array $parts) {}

	public function built(): bool {
		return $this->parts !== [];
	}
}
