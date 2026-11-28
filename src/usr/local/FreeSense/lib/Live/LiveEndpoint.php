<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use DOMDocument;

/** The HTTPS listener a live statistics stream belongs to: the paired LAN listener or the WebUI listener. */
interface LiveEndpoint {
	/** @return array{0: string, 1: int} the listener address and port */
	public function liveListener(): array;

	public function allowsClient(string $peer): bool;

	/** A digest of the approval; a stream ends when it changes. */
	public function liveApproval(): string;

	/** Whether this credential may still read interface statistics through this listener. */
	public function liveAllows(DOMDocument $doc, string $binding, int $now): bool;
}
