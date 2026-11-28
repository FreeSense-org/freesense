<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * system/nicsettings (profile, checksum_default, adapters/<id>) and system/hn_altq_enable in the
 * configuration document, in the shape the pinned 1.1/1.2 data uses.
 */
final readonly class NicSettingsDocument {
	public function __construct(private DOMDocument $document) {}

	private function system(bool $create): ?DOMElement {
		$root = $this->document->documentElement;
		$system = XmlFields::child($root, 'system');
		if ($system === null && $create) {
			$system = $root->appendChild($this->document->createElement('system'));
		}
		return $system;
	}

	private function section(bool $create): ?DOMElement {
		$system = $this->system($create);
		$section = $system === null ? null : XmlFields::child($system, 'nicsettings');
		if ($section === null && $create) {
			$section = $system->appendChild($this->document->createElement('nicsettings'));
		}
		return $section;
	}

	private function adapters(bool $create): ?DOMElement {
		$section = $this->section($create);
		$adapters = $section === null ? null : XmlFields::child($section, 'adapters');
		if ($adapters === null && $create) {
			$adapters = $section->appendChild($this->document->createElement('adapters'));
		}
		return $adapters;
	}

	public function profile(): NicProfile {
		$section = $this->section(false);
		return NicProfile::fromName($section === null ? null : XmlFields::optionalText($section, 'profile'));
	}

	/** The imported "checksum offload off for every adapter" setting; it can only be cleared. */
	public function checksumDefaultOff(): bool {
		$section = $this->section(false);
		return $section !== null && XmlFields::optionalText($section, 'checksum_default') === 'off';
	}

	public function hnAltq(): bool {
		$system = $this->system(false);
		return $system !== null && XmlFields::child($system, 'hn_altq_enable') !== null;
	}

	/** The saved record of an adapter. A key without the "nic_" prefix is read as the pinned code did. */
	private function record(string $id): ?DOMElement {
		$adapters = $this->adapters(false);
		return $adapters === null ? null : (XmlFields::child($adapters, $id) ?? XmlFields::child($adapters, substr($id, 4)));
	}

	public function saved(string $id): AdapterSettings {
		$record = $this->record($id);
		return $record === null ? AdapterSettings::defaults() : AdapterSettings::fromStored($this->fields($record));
	}

	/** @return array<string,array{device:string,settings:AdapterSettings}> saved adapters by id that name a device */
	public function allSaved(): array {
		$result = [];
		$adapters = $this->adapters(false);
		foreach ($adapters === null ? [] : XmlFields::elements($adapters) as $record) {
			$fields = $this->fields($record);
			$device = is_string($fields['device'] ?? null) ? $fields['device'] : '';
			if ($device !== '') {
				$result[$record->tagName] = ['device' => $device, 'settings' => AdapterSettings::fromStored($fields)];
			}
		}
		return $result;
	}

	/** device => saved boot-relevant tuning, for the loader drop-in */
	public function bootTuning(): array {
		$result = [];
		foreach ($this->allSaved() as $entry) {
			$result[$entry['device']] = $entry['settings']->tuning;
		}
		return $result;
	}

	/** @return array<string,mixed> */
	private function fields(DOMElement $record): array {
		$fields = [];
		foreach (XmlFields::elements($record) as $child) {
			if ($child->tagName === 'tuning') {
				foreach (XmlFields::elements($child) as $item) {
					$fields['tuning'][$item->tagName] = XmlFields::text($item);
				}
			} elseif (!$child->firstElementChild) {
				$fields[$child->tagName] = XmlFields::text($child);
			}
		}
		return $fields;
	}

	/** device => interface description, for assigned adapters */
	public function assignments(): array {
		$result = [];
		$path = new DOMXPath($this->document);
		foreach ($path->query('/freesense/interfaces/*') as $node) {
			$device = trim($path->evaluate('string(if)', $node));
			if ($device !== '') {
				$description = trim($path->evaluate('string(descr)', $node));
				$result[$device] = $description !== '' ? $description : strtoupper($node->localName);
			}
		}
		return $result;
	}

	/** Changes whenever any NIC setting changes; an adapter's identity is part of its own revision. */
	public function revision(string $identity = ''): string {
		$adapters = [];
		foreach ($this->adapters(false) === null ? [] : XmlFields::elements($this->adapters(false)) as $record) {
			$adapters[$record->tagName] = $this->fields($record);
		}
		ksort($adapters);
		return hash('sha256', json_encode([
			'profile' => $this->profile()->value, 'checksumDefaultOff' => $this->checksumDefaultOff(),
			'hnAltq' => $this->hnAltq(), 'adapters' => $adapters, 'identity' => $identity,
		], JSON_THROW_ON_ERROR));
	}

	/** Stores identity and settings as the pinned _store_identity()/_save_adapter() did. */
	public function saveAdapter(NicAdapter $adapter, AdapterSettings $settings): void {
		$id = $adapter->id();
		$adapters = $this->adapters(true);
		$legacy = XmlFields::child($adapters, substr($id, 4));
		if ($legacy !== null) {
			$adapters->removeChild($legacy);
		}
		$record = XmlFields::child($adapters, $id) ?? $adapters->appendChild($this->document->createElement($id));
		while ($record->firstChild !== null) {
			$record->removeChild($record->firstChild);
		}
		$this->put($record, 'mac', $adapter->link->mac);
		$this->put($record, 'device', $adapter->device());
		$this->put($record, 'driver', $adapter->driverName());
		foreach ($settings->offloads as $name => $value) {
			$this->put($record, $name, $value);
		}
		if ($settings->mtu !== null) {
			$this->put($record, 'mtu', (string)$settings->mtu);
		}
		if ($settings->tuning !== []) {
			$tuning = $record->appendChild($this->document->createElement('tuning'));
			foreach ($settings->tuning as $name => $value) {
				$this->put($tuning, $name, $value);
			}
		}
	}

	public function saveProfile(NicProfile $profile, bool $checksumDefaultOff, bool $hnAltq): void {
		$section = $this->section(true);
		$this->replaceChild($section, 'profile', $profile->value);
		$this->replaceChild($section, 'checksum_default', $checksumDefaultOff ? 'off' : null);
		$system = $this->system(true);
		$this->replaceChild($system, 'hn_altq_enable', $hnAltq ? '' : null);
	}

	private function put(DOMElement $parent, string $name, string $value): void {
		if (!preg_match('/^[a-z][a-z0-9_]*$/D', $name)) {
			throw new InvalidArgumentException('Invalid configuration field name.');
		}
		$parent->appendChild($this->document->createElement($name))->appendChild($this->document->createTextNode($value));
	}

	/** Sets a text child, or removes it when $value is null. An empty string makes an empty element. */
	private function replaceChild(DOMElement $parent, string $name, ?string $value): void {
		$existing = XmlFields::child($parent, $name);
		if ($existing !== null) {
			$parent->removeChild($existing);
		}
		if ($value !== null) {
			$child = $parent->appendChild($this->document->createElement($name));
			if ($value !== '') {
				$child->appendChild($this->document->createTextNode($value));
			}
		}
	}
}
