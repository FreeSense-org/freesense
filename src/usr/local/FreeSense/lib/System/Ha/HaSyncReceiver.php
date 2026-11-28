<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use DOMDocument;
use DomainException;
use InvalidArgumentException;

/**
 * The receiving side of the configuration sync. It decodes the payload against the allowlist and replaces only the named
 * parts in the document it is given (the caller holds the configuration lock and saves). A node that itself pushes its
 * configuration to a peer refuses to receive, so two nodes cannot overwrite each other in a loop.
 */
final readonly class HaSyncReceiver {
	/** @throws DomainException 'sync_loop' when this node has a sync target */
	public function guard(DOMDocument $document): void {
		if (HaSyncSettings::read($document)->syncEnabled()) {
			throw new DomainException('sync_loop');
		}
	}

	/**
	 * @return list<string> the switches whose parts were replaced
	 * @throws InvalidArgumentException when the data is not accepted (nothing was changed)
	 * @throws DomainException 'sync_loop'
	 */
	public function receive(DOMDocument $document, string $json): array {
		$this->guard($document);
		$data = json_decode($json, true, 8);
		if (!is_array($data)) {
			throw new InvalidArgumentException('The synchronization data is not valid JSON.');
		}
		return SyncPayload::decode($data)->apply($document);
	}
}
