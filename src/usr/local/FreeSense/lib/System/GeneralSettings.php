<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;

/**
 * The General Setup state read from `/freesense/system`: identity, DNS, localisation, list page defaults and the login page.
 * Element names and meanings are the pinned 1.2 ones (`hostname`, `domain`, `dnsserver`, `dnsNgw`, `dnsNhost`,
 * `dnsallowoverride`, `dnslocalhost`, `timezone`, `timeservers`, `language`, `webgui/*`, `login_message`).
 * Reading never refuses a value; validation belongs to GeneralSettingsEditor.
 */
final readonly class GeneralSettings {
	public const string DEFAULT_TIMEZONE = 'Etc/UTC';
	public const string DEFAULT_LANGUAGE = 'en_US';
	/** Shipped system languages (D1a-15). Other stored values are kept but cannot be newly selected. */
	public const array LANGUAGES = ['en_US' => 'English', 'de_DE' => 'Deutsch'];
	public const array DNS_RESOLUTION = [
		'' => 'Use local DNS (127.0.0.1), fall back to remote DNS Servers (Default)',
		'local' => 'Use local DNS (127.0.0.1), ignore remote DNS Servers',
		'remote' => 'Use remote DNS Servers, ignore local DNS',
	];
	public const int MAX_DNS_SERVERS = 8;

	/** @param list<DnsServerEntry> $dnsServers */
	public function __construct(public string $hostname, public string $domain, public array $dnsServers, public bool $dnsAllowOverride,
		public string $dnsResolution, public string $timezone, public TimeServers $timeServers, public string $language,
		public GuiDefaults $gui, public LoginPage $login) {}

	public static function section(DOMDocument $document): ?DOMElement {
		$nodes = (new DOMXPath($document))->query('/freesense/system');
		return $nodes->length === 1 && $nodes->item(0) instanceof DOMElement ? $nodes->item(0) : null;
	}

	private static function flag(?DOMElement $parent, string $name): bool {
		return $parent !== null && XmlFields::optionalText($parent, $name) !== null;
	}

	public static function fromDocument(DOMDocument $document): self {
		$system = self::section($document);
		if ($system === null) {
			return new self('', '', [], false, '', self::DEFAULT_TIMEZONE, TimeServers::fromStored(null), self::DEFAULT_LANGUAGE, new GuiDefaults(), new LoginPage());
		}
		$servers = [];
		foreach ($system->childNodes as $node) {
			if (!$node instanceof DOMElement || $node->tagName !== 'dnsserver') continue;
			$address = trim(XmlFields::text($node));
			if ($address === '') continue;
			// Positions in the stored list are 1-based and keep pairing each server with its gateway and host name.
			$position = count($servers) + 1;
			$gateway = trim(XmlFields::optionalText($system, "dns{$position}gw") ?? '');
			$host = trim(XmlFields::optionalText($system, "dns{$position}host") ?? '');
			$servers[] = new DnsServerEntry($address, $host === '' ? null : $host, $gateway === '' ? DnsServerEntry::NO_GATEWAY : $gateway);
		}
		$webgui = XmlFields::child($system, 'webgui');
		$flags = [];
		foreach (GuiDefaults::FLAGS as $wire => [$element]) $flags[$wire] = self::flag($webgui, $element);
		$resolution = trim(XmlFields::optionalText($system, 'dnslocalhost') ?? '');
		$timezone = trim(XmlFields::optionalText($system, 'timezone') ?? '');
		$language = trim(XmlFields::optionalText($system, 'language') ?? '');
		return new self(trim(XmlFields::optionalText($system, 'hostname') ?? ''), trim(XmlFields::optionalText($system, 'domain') ?? ''),
			$servers, self::flag($system, 'dnsallowoverride'), array_key_exists($resolution, self::DNS_RESOLUTION) ? $resolution : '',
			$timezone === '' ? self::DEFAULT_TIMEZONE : $timezone, TimeServers::fromStored(XmlFields::optionalText($system, 'timeservers')),
			$language === '' ? self::DEFAULT_LANGUAGE : $language, GuiDefaults::fromFlags($flags),
			new LoginPage(self::flag($webgui, 'loginshowhost'), self::flag($webgui, 'loginhideversion'),
				LoginPage::decode(XmlFields::optionalText($system, 'login_message'))));
	}

	/** The wire shape of the page (also the shape of a save request, minus the revision). */
	public function record(): array {
		return ['hostname' => $this->hostname, 'domain' => $this->domain,
			'dns_servers' => array_map(static fn(DnsServerEntry $entry): array => $entry->record(), $this->dnsServers),
			'dns_allow_override' => $this->dnsAllowOverride, 'dns_resolution' => $this->dnsResolution,
			'timezone' => $this->timezone, 'timeservers' => $this->timeServers->hosts, 'language' => $this->language]
			+ $this->gui->flags() + $this->login->flags() + ['login_message' => $this->login->message];
	}

	public function revision(): string {
		return hash('sha256', "freesense-general-setup-v1\n" . json_encode($this->record(), JSON_THROW_ON_ERROR));
	}

	public function fqdn(): string {
		return $this->domain === '' ? $this->hostname : $this->hostname . '.' . $this->domain;
	}

	/** Which parts of the appliance a change touches, so the receipt and the apply step can name them. */
	public function changes(self $before): array {
		$changed = [];
		if ($this->hostname !== $before->hostname || $this->domain !== $before->domain) $changed[] = 'identity';
		if ($this->dnsServers != $before->dnsServers || $this->dnsAllowOverride !== $before->dnsAllowOverride
			|| $this->dnsResolution !== $before->dnsResolution) $changed[] = 'dns';
		if ($this->timezone !== $before->timezone) $changed[] = 'timezone';
		if ($this->timeServers != $before->timeServers) $changed[] = 'timeservers';
		if ($this->language !== $before->language) $changed[] = 'language';
		if ($this->gui != $before->gui) $changed[] = 'gui';
		if ($this->login != $before->login) $changed[] = 'login';
		return $changed;
	}
}
