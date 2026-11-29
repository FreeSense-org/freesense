<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Net;

/** Sends provider requests. The appliance uses cURL; tests supply recorded answers. */
interface HttpClient {
	public function send(HttpRequest $request, Route $route): HttpResponse;
}
