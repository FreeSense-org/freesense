<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

/** One Dynamic DNS service. It sends the new address and says whether the service accepted it. */
interface Provider {
	public function update(UpdateRequest $request, ProviderSession $session): UpdateResult;
}
