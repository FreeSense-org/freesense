<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

/** One HTTPS exchange with the other node. Implementations check the certificate as the target says and never follow redirects. */
interface HaPeerTransport {
	/**
	 * @param array<string,string> $headers
	 * @throws HaPeerFailure when the connection, the certificate check or the answer fails
	 */
	public function send(HaPeerTarget $target, string $method, string $path, array $headers, string $body): HaPeerResponse;
}
