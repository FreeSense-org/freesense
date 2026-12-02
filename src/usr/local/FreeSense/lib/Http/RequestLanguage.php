<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;

/* What one request has learned about who asks and which configuration it read, so its answer can be translated. */
final class RequestLanguage {
	public ?DOMDocument $document = null;
	public ?ApiIdentity $identity = null;

	public function note(DOMDocument $document, ?ApiIdentity $identity = null): void {
		$this->document = $document;
		$this->identity = $identity;
	}
}
