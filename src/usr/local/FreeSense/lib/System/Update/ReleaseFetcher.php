<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** The HTTP boundary of the updater: the bytes of one document. Tests and offline recovery supply their own. */
interface ReleaseFetcher {
	/**
	 * @return string the body of a 200 answer, at most $limit bytes
	 * @throws UpdateRefused (network) when the server cannot be reached, answers anything but 200 or sends more than $limit bytes
	 */
	public function fetch(string $url, int $limit): string;
}
