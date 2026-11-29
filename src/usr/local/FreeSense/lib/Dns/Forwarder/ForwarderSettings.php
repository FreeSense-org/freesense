<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns\Forwarder;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\RecordList;
use FreeSense\Config\XmlFields;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The General Settings of Services > DNS Forwarder, kept in the 1.2 `dnsmasq` section: flags are empty elements,
 * `interface` a comma separated list (empty for all) and `custom_options` base64.
 */
final readonly class ForwarderSettings {
	public const array FLAGS = ['enable', 'regdhcp', 'regdhcpstatic', 'dhcpfirst', 'no_system_dns', 'strict_order', 'domain_needed',
		'no_private_reverse', 'strictbind'];
	public const int MAX_CUSTOM_BYTES = 8192;

	/** @param array<string,bool> $flags @param list<string> $interfaces empty for all */
	private function __construct(private array $flags, public string $port, public array $interfaces, public string $customOptions) {}

	public function flag(string $name): bool {
		return $this->flags[$name];
	}

	public function enabled(): bool {
		return $this->flags['enable'];
	}

	public function listenPort(): int {
		return $this->port === '' ? 53 : (int)$this->port;
	}

	public static function fromDocument(DOMDocument $document): self {
		$section = XmlFields::child($document->documentElement, 'dnsmasq');
		$text = static fn(string $name): string => $section === null ? '' : trim(XmlFields::optionalText($section, $name) ?? '');
		$flags = [];
		foreach (self::FLAGS as $name) {
			$flags[$name] = $section !== null && (new DOMXPath($document))->query($name, $section)->length > 0;
		}
		$port = $text('port');
		if ($port !== '' && (preg_match('/\A[1-9][0-9]{0,4}\z/', $port) !== 1 || (int)$port > 65535)) {
			throw new InvalidArgumentException('The saved DNS Forwarder port is invalid.');
		}
		$encoded = $text('custom_options');
		$custom = $encoded === '' ? '' : base64_decode($encoded, true);
		if ($custom === false) throw new InvalidArgumentException('The saved DNS Forwarder custom options are invalid.');
		return new self($flags, $port, array_values(array_filter(array_map('trim', explode(',', $text('interface'))),
			static fn(string $entry): bool => $entry !== '')), $custom);
	}

	public static function revision(DOMDocument $document): string {
		return (new RecordList('dnsmasq', 'hosts'))->revision($document);
	}

	/** @return array<string,string> the "Interfaces" list: the pinned listen entries; nothing selected means all */
	public static function interfaceChoices(DOMDocument $document): array {
		$choices = ResolverInterfaces::choices($document);
		unset($choices[ResolverInterfaces::ALL]);
		return $choices;
	}

	/** @return list<string> the custom options, one per dnsmasq long option without the leading dashes */
	public static function options(string $custom): array {
		return preg_split('/\s+/', trim($custom), -1, PREG_SPLIT_NO_EMPTY) ?: [];
	}

	/** Whether the enabled DNS Resolver already uses this port, as its listen port or for SSL/TLS clients. */
	public static function resolverHolds(DOMDocument $document, int $port): bool {
		$resolver = ResolverSettings::fromDocument($document);
		return $resolver->enabled && ($port === $resolver->listener->port || ($resolver->listener->tls && $port === $resolver->listener->tlsPort));
	}

	/** The other half of the exclusion, checked when the DNS Resolver is saved. */
	public static function requireFreePort(DOMDocument $document): void {
		$forwarder = self::fromDocument($document);
		if ($forwarder->enabled() && self::resolverHolds($document, $forwarder->listenPort())) {
			throw new InvalidField('enabled', 'The DNS Forwarder is enabled using this port. Choose a non-conflicting port, or disable DNS Forwarder.');
		}
	}

	private static function dhcpServing(DOMDocument $document): bool {
		return (new DOMXPath($document))->query('/freesense/dhcpd/*/enable | /freesense/dhcpdv6/*/enable')->length > 0;
	}

	/**
	 * Check and store the General Settings. Fields that are not part of the form (`regdhcp`) stay as saved.
	 * @param array<string,mixed> $v @param ?callable(list<string>):bool $accepts asks dnsmasq whether it takes the custom options
	 */
	public static function save(DOMDocument $document, string $revision, array $v, bool $mayEditCustom, ?callable $accepts = null): void {
		if (!hash_equals(self::revision($document), $revision)) {
			throw new DomainException('The saved DNS Forwarder settings changed. Refresh before saving.');
		}
		$before = self::fromDocument($document);
		$port = trim((string)$v['port']);
		if ($port !== '' && (preg_match('/\A[1-9][0-9]{0,4}\z/', $port) !== 1 || (int)$port > 65535)) {
			throw new InvalidField('port', 'A valid port number must be specified.');
		}
		if ($v['enable'] && self::resolverHolds($document, $port === '' ? 53 : (int)$port)) {
			throw new InvalidField('port', 'The DNS Resolver is enabled using this port. Choose a non-conflicting port, or disable DNS Resolver.');
		}
		foreach (['regdhcpstatic', 'dhcpfirst'] as $name) {
			if ($v[$name] && !$before->flag($name) && !self::dhcpServing($document)) {
				throw new InvalidField($name, 'DHCP Server must be enabled for DHCP Registration to work in DNS Forwarder.');
			}
		}
		$choices = self::interfaceChoices($document);
		$interfaces = array_values(array_unique($v['interface']));
		foreach ($interfaces as $entry) {
			if (!isset($choices[$entry]) && !in_array($entry, $before->interfaces, true)) {
				throw new InvalidField('interface', "$entry is not an interface the DNS Forwarder can listen on.");
			}
		}
		$custom = trim(str_replace("\r\n", "\n", (string)$v['custom_options']));
		if ($custom !== trim($before->customOptions)) {
			if (!$mayEditCustom) {
				throw new InvalidField('custom_options', 'Changing custom options requires the DNS Forwarder custom configuration privilege.');
			}
			if (strlen($custom) > self::MAX_CUSTOM_BYTES || preg_match('//u', $custom) !== 1 || preg_match('/[^\P{C}\n\t]/u', $custom) === 1
				|| ($custom !== '' && $accepts !== null && !$accepts(self::options($custom)))) {
				throw new InvalidField('custom_options', 'Invalid custom options');
			}
		}
		$section = XmlFields::child($document->documentElement, 'dnsmasq')
			?? $document->documentElement->appendChild($document->createElement('dnsmasq'));
		$values = [];
		foreach (self::FLAGS as $name) {
			if (array_key_exists($name, $v)) $values[$name] = $v[$name] === true;
		}
		RecordList::write($section, $values + [
			'custom_options' => $custom === '' ? null : base64_encode($custom),
			'port' => $port === '' ? null : $port,
			'interface' => $interfaces === [] ? null : implode(',', $interfaces),
		]);
	}
}
