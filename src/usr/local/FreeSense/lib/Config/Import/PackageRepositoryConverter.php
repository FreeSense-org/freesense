<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\System\Packages\PackageRepositories;
use FreeSense\Validation\InvalidField;

/**
 * `packagerepos` keeps its 1.2 elements. Each custom repository goes through the rules of its owner (PackageRepositories), in
 * the configured order, which is the priority order; one it cannot accept is reported and left out.
 */
final class PackageRepositoryConverter implements SectionConverter {
	private const array KNOWN = ['id', 'name', 'descr', 'url', 'signature_type', 'keydata', 'enable', 'ack_unsigned'];

	public function sections(): array {
		return ['packagerepos'];
	}

	public function convert(ImportContext $context): void {
		$section = $context->section('packagerepos');
		if ($section === null) {
			return;
		}
		$repositories = new PackageRepositories($context->target);
		foreach (ImportContext::children($section) as $child) {
			if ($child->tagName === 'pkgrepo') {
				$this->repository($context, $repositories, $child);
			} elseif ($child->tagName === 'freebsd') {
				$repositories->setFreebsd(true);
			} elseif (ImportContext::populated($child)) {
				$context->unsupported("Package repositories: the setting \"{$child->tagName}\" is not applied.");
			}
		}
	}

	private function repository(ImportContext $context, PackageRepositories $repositories, DOMElement $entry): void {
		if (!ImportContext::populated($entry)) {
			return;
		}
		$name = ImportContext::text($entry, 'name');
		foreach (ImportContext::children($entry) as $child) {
			if (!in_array($child->tagName, self::KNOWN, true) && ImportContext::populated($child)) {
				$context->unsupported("Package repository \"$name\": the setting \"{$child->tagName}\" is not applied.");
			}
		}
		try {
			$repositories->import(['name' => $name, 'descr' => ImportContext::text($entry, 'descr'), 'url' => ImportContext::text($entry, 'url'),
				'signature_type' => ImportContext::text($entry, 'signature_type'), 'keydata' => ImportContext::text($entry, 'keydata'),
				'enable' => ImportContext::has($entry, 'enable'), 'ack_unsigned' => ImportContext::has($entry, 'ack_unsigned')],
				ImportContext::text($entry, 'id'));
		} catch (InvalidField $error) {
			$context->unsupported("Package repository \"$name\" is not imported: " . rtrim($error->getMessage(), '.') . '.');
		}
	}
}
