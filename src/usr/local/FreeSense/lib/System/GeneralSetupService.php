<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Web\AdminAccessSettings;

/**
 * The two General Setup operations. Save validates and writes the configuration under the writer lock and never touches the
 * running system. Apply reads the saved settings under the same lock and brings the system in line, step by step.
 */
final readonly class GeneralSetupService {
	public function __construct(private ConfigurationStore $store, private GeneralSettingsEditor $editor = new GeneralSettingsEditor(),
		private GeneralApply $apply = new GeneralApply()) {}

	public static function forStore(ConfigurationStore $store): self {
		return new self($store);
	}

	/** @param callable(DOMDocument):mixed $authorize returns the authenticated identity, or throws to refuse */
	public function save(string $revision, array $values, callable $authorize): array {
		return $this->store->editDocument(function (DOMDocument $document) use ($revision, $values, $authorize): array {
			$identity = $authorize($document);
			$result = $this->editor->edit($document, $revision, $values);
			$warnings = $result['warnings'];
			if (in_array('identity', $result['changes'], true)) {
				$warnings[] = 'The host name or domain changed. A management certificate issued for the old name no longer matches it. The certificate is not replaced automatically.';
			}
			$receipt = ['revision' => $result['settings']->revision(), 'changes' => $result['changes'], 'warnings' => $warnings];
			if (is_object($identity) && isset($identity->username) && is_string($identity->username)) {
				$receipt['browserTitle'] = AdminAccessSettings::title($document, $identity->username);
			}
			return $receipt;
		});
	}

	/** @return array{revision:string,ok:bool,steps:list<array{step:string,ok:bool,detail:string}>} */
	public function apply(string $revision, callable $authorize): array {
		return $this->store->withLockedDocument(function (DOMDocument $document) use ($revision, $authorize): array {
			$authorize($document);
			$settings = GeneralSettings::fromDocument($document);
			if (!hash_equals($settings->revision(), $revision)) {
				throw new DomainException('The General Setup settings changed. Refresh before applying.');
			}
			$steps = $this->apply->apply($document, $settings, DnsGatewayCatalog::fromDocument($document));
			return ['revision' => $revision, 'ok' => array_all($steps, static fn(ApplyStep $step): bool => $step->ok),
				'steps' => array_map(static fn(ApplyStep $step): array => $step->record(), $steps)];
		});
	}
}
