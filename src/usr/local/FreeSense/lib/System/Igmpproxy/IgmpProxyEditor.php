<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Igmpproxy;

use DomainException;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The one writer of the `igmpproxy` section and `syslog/igmpxverbose` (pinned services_igmpproxy.inc): general settings, and
 * adding, changing and deleting entries by their position. Every change is staged until Apply Changes restarts the proxy.
 */
final class IgmpProxyEditor {
	public static function revision(DOMDocument $document): string {
		$path = new DOMXPath($document);
		$part = '';
		foreach (['/*/igmpproxy', '/*/syslog/igmpxverbose'] as $query) {
			foreach ($path->query($query) ?: [] as $node) $part .= $node->C14N() . "\0";
		}
		return hash('sha256', $part);
	}

	/** @return array<string,string> role => label: enabled interfaces with a configured address */
	public static function interfaceChoices(DOMDocument $document): array {
		try {
			$choices = [];
			foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) {
				if (trim($binding->field('ipaddr') ?? '') !== '') $choices[$role] = $binding->field('descr') ?: strtoupper($role);
			}
			return $choices;
		} catch (InvalidArgumentException) {
			return [];
		}
	}

	private static function check(DOMDocument $document, string $revision): void {
		if (!hash_equals(self::revision($document), $revision)) throw new DomainException('The IGMP proxy settings changed. Refresh before saving.');
		if ($document->documentElement === null) throw new DomainException('The configuration is empty.');
	}

	public static function saveSettings(DOMDocument $document, string $revision, bool $enable, bool $verbose): void {
		self::check($document, $revision);
		if ($enable && !IgmpProxySettings::fromDocument($document)->complete()) {
			throw new InvalidField('enable', 'At least one upstream and one downstream interface must be added.');
		}
		ConfigSection::create($document, 'igmpproxy')->setFlag('enable', $enable);
		if ($verbose || (new DOMXPath($document))->query('/*/syslog')?->length) {
			ConfigSection::create($document, 'syslog')->setFlag('igmpxverbose', $verbose);
		}
	}

	/** @return list<DOMElement> */
	private static function entries(DOMDocument $document): array {
		$result = [];
		foreach ((new DOMXPath($document))->query('/*/igmpproxy/igmpentry') ?: [] as $node) {
			// The same entries, in the same order, as IgmpProxySettings reads.
			$path = new DOMXPath($document);
			if ($node instanceof DOMElement && trim((string)$path->evaluate('string(ifname)', $node) . $path->evaluate('string(type)', $node)) !== '') {
				$result[] = $node;
			}
		}
		return $result;
	}

	/**
	 * Add (`$index` null) or replace the entry at a position.
	 * @param array{ifname:string,type:string,threshold:string,networks:list<string>,descr:string} $f
	 */
	public static function saveEntry(DOMDocument $document, string $revision, ?int $index, array $f): void {
		self::check($document, $revision);
		$entries = self::entries($document);
		if ($index !== null && !isset($entries[$index])) throw new DomainException('That IGMP entry no longer exists. Refresh the list.');
		if (!isset(self::interfaceChoices($document)[$f['ifname']])) throw new InvalidField('ifname', 'A valid interface must be selected.');
		if (!isset(IgmpProxySettings::TYPES[$f['type']])) throw new InvalidField('type', 'A valid type must be selected.');
		foreach (IgmpProxySettings::fromDocument($document)->entries as $number => $other) {
			if ($number === $index) continue;
			if ($f['type'] === 'upstream' && $other['type'] === 'upstream') {
				throw new InvalidField('type', "Only one 'upstream' interface can be configured.");
			}
			if ($other['ifname'] === $f['ifname']) throw new InvalidField('ifname', 'That interface already has an IGMP entry.');
		}
		$threshold = trim($f['threshold']);
		if (!IgmpProxySettings::validThreshold($threshold)) throw new InvalidField('threshold', 'Threshold value should be between -1 and 256.');
		$networks = [];
		foreach ($f['networks'] as $network) {
			$network = trim((string)$network);
			if ($network === '') continue;
			if (!IgmpProxySettings::validNetwork($network)) {
				throw new InvalidField('networks', "The following submitted address is invalid: $network");
			}
			$networks[] = $network;
		}
		if ($index === null && count($entries) >= IgmpProxySettings::MAX_ENTRIES) {
			throw new InvalidField('ifname', 'There are too many IGMP entries.');
		}
		$descr = trim($f['descr']);
		if (preg_match('/[\x00-\x1f\x7f]/', $descr) === 1) throw new InvalidField('descr', 'The description must be one line.');

		$entry = $document->createElement('igmpentry');
		foreach (['ifname' => $f['ifname'], 'threshold' => $threshold, 'type' => $f['type'], 'address' => implode(' ', $networks),
			'descr' => $descr] as $name => $value) {
			$child = $entry->appendChild($document->createElement($name));
			if ($value !== '') $child->appendChild($document->createTextNode($value));
		}
		ConfigSection::create($document, 'igmpproxy');
		$section = (new DOMXPath($document))->query('/*/igmpproxy')->item(0);
		if ($index === null) $section->appendChild($entry);
		else $section->replaceChild($entry, $entries[$index]);
	}

	public static function deleteEntry(DOMDocument $document, string $revision, int $index): void {
		self::check($document, $revision);
		$entry = self::entries($document)[$index] ?? throw new DomainException('That IGMP entry no longer exists. Refresh the list.');
		$entry->parentNode->removeChild($entry);
	}
}
