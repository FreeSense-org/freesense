<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DOMDocument;
use DomainException;
use FreeSense\Dns\SystemNameServers;
use FreeSense\Language\Catalogues;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * Validate a General Setup save against the saved configuration, then write it. Nothing is written when any rule fails.
 * Rules that need the routing configuration (gateway family, connected networks) read it from the same document under the writer lock.
 */
final readonly class GeneralSettingsEditor {
	public function __construct(private TimezoneCatalog $zones = new TimezoneCatalog(), private GeneralSettingsWriter $writer = new GeneralSettingsWriter(),
		private Catalogues $languages = new Catalogues()) {}

	/**
	 * @param array<string,mixed> $values the typed request fields; the command schema made every field required
	 * @return array{settings:GeneralSettings,changes:list<string>,warnings:list<string>}
	 */
	public function edit(DOMDocument $document, string $revision, array $values): array {
		$before = GeneralSettings::fromDocument($document);
		if (!hash_equals($before->revision(), $revision)) {
			throw new DomainException('The General Setup settings changed. Refresh before saving.');
		}
		$gateways = DnsGatewayCatalog::fromDocument($document);
		$after = $this->validated($values, $before, $gateways);
		$this->writer->write($document, $after);
		return ['settings' => $after, 'changes' => $after->changes($before), 'warnings' => self::warnings($after)];
	}

	public function validated(array $values, GeneralSettings $before, DnsGatewayCatalog $gateways): GeneralSettings {
		$hostname = trim((string)($values['hostname'] ?? ''));
		if ($hostname === '') throw new InvalidField('hostname', 'Enter the host name.');
		if (str_contains($hostname, '.') && TextFormat::Hostname->accepts($hostname)) {
			throw new InvalidField('hostname', 'Enter the host name without the domain part.');
		}
		if (!TextFormat::DnsLabel->accepts($hostname)) {
			throw new InvalidField('hostname', "Use only letters, digits and '-' in the host name, and do not start or end it with '-'.");
		}
		$domain = trim((string)($values['domain'] ?? ''));
		if ($domain === '') throw new InvalidField('domain', 'Enter the domain.');
		if (!TextFormat::DnsDomain->accepts($domain) || strlen($hostname) + 1 + strlen($domain) > 253) {
			throw new InvalidField('domain', "Use only letters, digits, '-' and '.' in the domain, and do not start it with '.' or '-'.");
		}
		$timezone = (string)($values['timezone'] ?? '');
		if (!$this->zones->contains($timezone)) throw new InvalidField('timezone', 'Select a timezone from the list.');
		$language = (string)($values['language'] ?? '');
		if (!array_key_exists($language, $this->languages->available())) {
			throw new InvalidField('language', 'Select one of the available languages.');
		}
		$resolution = (string)($values['dns_resolution'] ?? '');
		if (!array_key_exists($resolution, GeneralSettings::DNS_RESOLUTION)) {
			throw new InvalidField('dns_resolution', 'Select a DNS resolution behavior from the list.');
		}
		$flags = [];
		foreach ([...array_keys(GuiDefaults::FLAGS), 'login_show_host', 'login_hide_version', 'dns_allow_override'] as $wire) {
			if (!is_bool($values[$wire] ?? null)) throw new InvalidField($wire, 'Select true or false.');
			$flags[$wire] = $values[$wire];
		}
		return new GeneralSettings($hostname, $domain, $this->dnsServers($values['dns_servers'] ?? null, $before, $gateways),
			$flags['dns_allow_override'], $resolution, $timezone, TimeServers::validated($values['timeservers'] ?? []), $language,
			GuiDefaults::fromFlags($flags), new LoginPage($flags['login_show_host'], $flags['login_hide_version'],
				self::message($values['login_message'] ?? '')));
	}

	/** @return list<DnsServerEntry> */
	private function dnsServers(mixed $rows, GeneralSettings $before, DnsGatewayCatalog $gateways): array {
		if (!is_array($rows) || !array_is_list($rows) || count($rows) > GeneralSettings::MAX_DNS_SERVERS) {
			throw new InvalidField('dns_servers', 'Enter up to ' . GeneralSettings::MAX_DNS_SERVERS . ' DNS servers.');
		}
		$previous = [];
		foreach ($before->dnsServers as $entry) $previous[$entry->address] = $entry->gateway;
		$entries = [];
		$seen = [];
		foreach ($rows as $index => $row) {
			$label = 'DNS server ' . ($index + 1);
			$address = is_array($row) && is_string($row['address'] ?? null) ? trim($row['address']) : '';
			if (str_contains($address, '%') || SystemNameServers::address($address) === null) {
				throw new InvalidField('dns_servers', "$label must be a unicast IPv4 or IPv6 address.");
			}
			$address = inet_ntop(inet_pton($address));
			if (isset($seen[$address])) {
				throw new InvalidField('dns_servers', "$label repeats $address. Each DNS server needs a unique address.");
			}
			$seen[$address] = true;
			$host = isset($row['hostname']) && is_string($row['hostname']) ? trim($row['hostname']) : '';
			if ($host !== '' && !TextFormat::Hostname->accepts($host)) {
				throw new InvalidField('dns_servers', "The host name of $label is not valid.");
			}
			$gateway = is_string($row['gateway'] ?? null) ? $row['gateway'] : DnsServerEntry::NO_GATEWAY;
			if ($gateway !== DnsServerEntry::NO_GATEWAY) {
				$entry = new DnsServerEntry($address, null, $gateway);
				if ($gateways->has($gateway)) {
					if ($gateways->family($gateway) !== $entry->family()) {
						throw new InvalidField('dns_servers', sprintf('The IPv%d gateway "%s" cannot carry %s, an IPv%d DNS server.',
							$gateways->family($gateway), $gateway, $address, $entry->family()));
					}
				} elseif (($previous[$address] ?? null) !== $gateway) {
					// A stored gateway name from an imported 1.2 file stays while it is unchanged; a new one must exist.
					throw new InvalidField('dns_servers', "The gateway \"$gateway\" for $label is not a configured gateway.");
				}
				$network = $gateways->connectedNetwork($address);
				if ($network !== null) {
					throw new InvalidField('dns_servers', "$address is part of the directly connected network $network, so it cannot use a gateway. Set its gateway to none.");
				}
			}
			$entries[] = new DnsServerEntry($address, $host === '' ? null : strtolower($host), $gateway);
		}
		return $entries;
	}

	private static function message(mixed $text): string {
		if (!is_string($text)) throw new InvalidField('login_message', 'Enter the login message as text.');
		$text = trim(str_replace(["\r\n", "\r"], "\n", $text));
		if (strlen($text) > LoginPage::MAX_MESSAGE_BYTES || preg_match('//u', $text) !== 1) {
			throw new InvalidField('login_message', 'The login message can hold up to ' . LoginPage::MAX_MESSAGE_BYTES . ' bytes of text.');
		}
		if (preg_match('/[<>]/', $text) === 1 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $text) === 1) {
			throw new InvalidField('login_message', 'Enter plain text only: no markup characters (< and >) or control characters.');
		}
		return $text;
	}

	/** Things worth saying that must not block the save. */
	public static function warnings(GeneralSettings $settings): array {
		$warnings = [];
		$labels = explode('.', strtolower($settings->domain));
		if (end($labels) === 'local') {
			$warnings[] =
				"The domain ends in '.local', which mDNS (Avahi, Bonjour, AirPrint) uses. Devices may not resolve this firewall. 'home.arpa' or 'local.lan' are safe alternatives.";
		}
		return $warnings;
	}
}
