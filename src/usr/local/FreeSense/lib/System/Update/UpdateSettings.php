<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;

/**
 * The update settings of System > Update > Settings: the release channel (`system/pkg_repo_conf_path`) and the dashboard
 * update check (`system/firmware/disablecheck`). They are stored and validated here; the update itself reads them.
 * Consumers: the Update page (channel) and the Dashboard update check (`checkDisabled`). The retired GitSync element
 * (`system/gitsync`) of an imported 1.2 configuration is neither read nor changed.
 */
final readonly class UpdateSettings {
	public const string ERROR_CHANNEL = 'That firmware branch would downgrade the running system and cannot be selected.';

	public function __construct(public UpdateChannel $channel, public bool $checkDisabled) {}

	public static function read(DOMDocument $document, ?string $version = null): self {
		return new self(UpdateChannel::fromStored(ConfigSection::find($document, 'system')->text('pkg_repo_conf_path'),
			$version ?? UpdateChannelCatalog::standard()->version()),
			ConfigSection::find($document, 'system', 'firmware')->text('disablecheck') !== null);
	}

	/** @return array{revision:string,fwbranch:string,disablecheck:bool} */
	public static function draft(DOMDocument $document): array {
		$view = self::read($document)->view();
		return ['revision' => hash('sha256', json_encode($view, JSON_THROW_ON_ERROR))] + $view;
	}

	/** @return array{fwbranch:string,disablecheck:bool} */
	public function view(): array {
		return ['fwbranch' => $this->channel->value, 'disablecheck' => $this->checkDisabled];
	}

	/**
	 * Validate every value, then write only the two elements this page owns.
	 * @param array{fwbranch:string,disablecheck:bool} $fields
	 * @return array{revision:string,fwbranch:string,disablecheck:bool}
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields, UpdateChannelCatalog $catalog): array {
		if (!hash_equals(self::draft($document)['revision'], $revision)) {
			throw new DomainException('The update settings changed. Refresh before saving.');
		}
		$channel = UpdateChannel::tryFrom($fields['fwbranch']);
		if ($channel === null || !$catalog->offers($channel)) {
			throw new InvalidField('fwbranch', self::ERROR_CHANNEL);
		}
		ConfigSection::create($document, 'system')->set('pkg_repo_conf_path', $channel->value);
		$firmware = ConfigSection::find($document, 'system', 'firmware');
		if ($fields['disablecheck']) {
			if ($firmware->text('disablecheck') === null) {
				ConfigSection::create($document, 'system', 'firmware')->set('disablecheck', '');
			}
		} elseif ($firmware->exists()) {
			$firmware->remove('disablecheck');
			self::dropEmptyFirmware($document);
		}
		return self::draft($document);
	}

	/** An empty `system/firmware` container is removed, as the pinned page did; one with other children stays. */
	private static function dropEmptyFirmware(DOMDocument $document): void {
		foreach ((new DOMXPath($document))->query('/*/system/firmware') as $node) {
			if (!$node->hasChildNodes() || trim($node->textContent) === '' && $node->childElementCount === 0) {
				$node->parentNode->removeChild($node);
			}
		}
	}
}
