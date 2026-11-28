<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\RouterAdvertisement;

use DOMDocument;
use DomainException;

/**
 * The advertising interfaces of one radvd instance, as pinned services_radvd_configure() writes one radvd.conf with an interface block per
 * interface whose Router Mode is not Disabled. The firewall approval and the daemon digest cover the combined configuration.
 */
final readonly class RouterAdvertisements {
	/** @param list<RouterAdvertisement> $enabled */
	private function __construct(public array $enabled) {}

	public static function fromDocument(DOMDocument $doc): self {
		$enabled = [];
		foreach (RouterAdvertisement::savedRoles($doc) as $role) {
			$settings = RouterAdvertisement::fromDocument($doc, $role);
			if ($settings->mode !== 'disabled') {
				$enabled[] = $settings;
			}
		}
		return new self($enabled);
	}

	public function empty(): bool {
		return $this->enabled === [];
	}

	public function render(): string {
		if ($this->enabled === []) {
			throw new DomainException('Router advertisements are disabled on every interface.');
		}
		return implode('', array_map(static fn(RouterAdvertisement $settings): string => $settings->render(), $this->enabled));
	}

	/** @return list<string> */
	public function devices(): array {
		return array_values(array_map(static fn(RouterAdvertisement $settings): string => (string)$settings->device, $this->enabled));
	}

	/** One revision over the settings of every offered interface (the Apply step covers them all, like the pinned single radvd.conf). */
	public static function revision(DOMDocument $doc): string {
		$parts = [];
		foreach (RouterAdvertisement::offeredRoles($doc) as $role) {
			$parts[$role] = RouterAdvertisement::snapshot($doc, $role)['revision'];
		}
		return hash('sha256', json_encode($parts, JSON_THROW_ON_ERROR));
	}
}
