<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Http\FormError;
use InvalidArgumentException;

/** One shaper change under the configuration writer lock, against the revision the page showed. */
final readonly class ShaperTransaction {
	public function __construct(private ConfigurationStore $store) {}

	/**
	 * @param Closure(DOMDocument): array<string,mixed> $change
	 * @param array<string,mixed> $fields the command's fields, for the errors
	 */
	public function run(string $revision, callable $authorize, array $fields, Closure $change): array {
		try {
			return $this->store->editDocument(function (DOMDocument $document) use ($revision, $authorize, $change): array {
				$authorize($document);
				if (!hash_equals(ShaperDocument::revision($document), $revision)) {
					throw new DomainException('The saved traffic shaper changed.');
				}
				$extra = $change($document);
				return ['revision' => ShaperDocument::revision($document)] + $extra;
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved configuration changed. Reload before submitting again.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $fields, $error->getMessage());
		}
	}
}
