<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DOMDocument;
use DOMElement;
use DOMXPath;
use InvalidArgumentException;

/**
 * Write validated General Setup values into `/freesense/system`. Only the elements this page owns are touched, in place when they
 * exist, so unrelated children (users, certificates, console settings, `webgui` options of other pages) and every other
 * section stay exactly as they were. A true flag is an empty element, a false flag no element, as in 1.2.
 */
final readonly class GeneralSettingsWriter {
	public function write(DOMDocument $document, GeneralSettings $settings): void {
		$sections = (new DOMXPath($document))->query('/freesense/system');
		if ($sections->length > 1 || ($sections->item(0) !== null && !$sections->item(0) instanceof DOMElement)) {
			throw new InvalidArgumentException('Expected a single system section.');
		}
		$system = $sections->item(0) ?? $document->documentElement->appendChild($document->createElement('system'));
		foreach (['hostname' => $settings->hostname, 'domain' => $settings->domain] as $name => $text) {
			self::setText($document, $system, $name, $text);
		}
		$this->writeTime($document,$system,$settings->timezone,$settings->timeServers);
		self::setText($document,$system,'language',$settings->language);
		$this->writeDns($document, $system, $settings->dnsServers, $settings->dnsAllowOverride);
		if ($settings->dnsResolution === '') self::remove($system, 'dnslocalhost');
		else self::setText($document, $system, 'dnslocalhost', $settings->dnsResolution);
		$message = $settings->login->encoded();
		if ($message === '') self::remove($system, 'login_message');
		else self::setText($document, $system, 'login_message', $message);

		$webgui = self::child($system, 'webgui');
		$flags = [];
		foreach (GuiDefaults::FLAGS as $wire => [$element]) $flags[$element] = $settings->gui->flags()[$wire];
		$flags['loginshowhost'] = $settings->login->showHost;
		$flags['loginhideversion'] = $settings->login->hideVersion;
		if ($webgui === null && in_array(true, $flags, true)) {
			$webgui = $system->appendChild($document->createElement('webgui'));
		}
		if ($webgui !== null) {
			foreach ($flags as $element => $on) self::setFlag($document, $webgui, $element, $on);
		}
	}

	public function writeTime(DOMDocument $document,DOMElement $system,string $timezone,TimeServers $servers): void {
		self::setText($document,$system,'timezone',$timezone);
		self::setText($document,$system,'timeservers',$servers->stored());
	}

	/** Replace the whole DNS group (`dnsserver`, `dnsNgw`, `dnsNhost`) at the place of the first old entry, keeping positions aligned. */
	public function writeDns(DOMDocument $document, DOMElement $system, array $servers, bool $override): void {
		self::setFlag($document, $system, 'dnsallowoverride', $override);
		$old = [];
		foreach ($system->childNodes as $node) {
			if ($node instanceof DOMElement && ($node->tagName === 'dnsserver' || preg_match('/\Adns[0-9]+(?:gw|host)\z/', $node->tagName) === 1)) {
				$old[] = $node;
			}
		}
		$anchor = null;
		foreach ($old as $node) {
			if ($node->tagName === 'dnsserver') { $anchor = $node; break; }
		}
		$anchor ??= $old[0] ?? null;
		$new = [];
		foreach ($servers as $entry) $new[] = self::element($document, 'dnsserver', $entry->address);
		foreach ($servers as $index => $entry) {
			$new[] = self::element($document, 'dns' . ($index + 1) . 'gw', $entry->gateway);
			if ($entry->hostname !== null) $new[] = self::element($document, 'dns' . ($index + 1) . 'host', $entry->hostname);
		}
		foreach ($new as $element) {
			if ($anchor !== null) $system->insertBefore($element, $anchor);
			else $system->appendChild($element);
		}
		foreach ($old as $node) $system->removeChild($node);
	}

	private static function element(DOMDocument $document, string $name, string $text): DOMElement {
		$element = $document->createElement($name);
		$element->appendChild($document->createTextNode($text));
		return $element;
	}

	private static function child(DOMElement $parent, string $name): ?DOMElement {
		foreach ($parent->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) return $node;
		}
		return null;
	}

	private static function remove(DOMElement $parent, string $name): void {
		foreach (iterator_to_array($parent->childNodes) as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) $parent->removeChild($node);
		}
	}

	private static function setText(DOMDocument $document, DOMElement $parent, string $name, string $text): void {
		$element = self::child($parent, $name);
		if ($element === null) {
			$parent->appendChild(self::element($document, $name, $text));
		} elseif ($element->textContent !== $text) {
			$element->replaceChildren($document->createTextNode($text));
		}
	}

	private static function setFlag(DOMDocument $document, DOMElement $parent, string $name, bool $on): void {
		$exists = self::child($parent, $name) !== null;
		if ($on && !$exists) $parent->appendChild($document->createElement($name));
		elseif (!$on && $exists) self::remove($parent, $name);
	}
}
