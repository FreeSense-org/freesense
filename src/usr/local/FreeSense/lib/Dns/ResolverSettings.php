<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Saved resolver policy shared by management and the native Unbound compiler. */
final readonly class ResolverSettings {
	public const int MAX_FORWARDERS = 4;

	private function __construct(public bool $enabled, public string $listen, public array $hosts, public array $forwarders, public array $zones,
		public bool $tls = false, public array $options = [], public array $accessLists = [], public array $accessRules = [],
		public bool $dnssec = false,
		public bool $registerLeases = false, public bool $registerStatic = false) {}

	public static function section(DOMDocument $doc): ?DOMElement {
		$sections = (new DOMXPath($doc))->query('/freesense/*[local-name()="unbound"]');
		$section = $sections->item(0);
		if ($sections->length > 1 || $section?->namespaceURI !== null || $section?->hasAttributes()) {
			throw new InvalidArgumentException('Expected one plain DNS resolver section.');
		}
		return $section;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$section = self::section($doc);
		if ($section === null) {
			return new self(false, 'lo0', [], [], []);
		}
		$enabled = false;
		$listen = null;
		$hosts = [];
		$forwarders = [];
		$accessLists = [];
		$zones = [];
		$dnssec = false;
		$tls = false;
		$addresses = [];
		$options = [];
		$registration = [];
		foreach (XmlFields::elements($section) as $node) {
			if (($node->tagName === ResolverOptions::MANUAL_ACCESS || isset((ResolverOptions::DIRECTIVES + ResolverOptions::DNSSEC)[$node->tagName]))
				|| isset(ResolverOptions::TUNING[$node->tagName])) {
				if (isset($options[$node->tagName])) {
					throw new InvalidArgumentException('Invalid or repeated advanced resolver option.');
				}
				$options[$node->tagName] = ResolverOptions::parse($node->tagName, XmlFields::text($node));
				continue;
			}
			switch ($node->tagName) {
				case 'regdhcp':
				case 'regdhcpstatic':
				case 'regovpnclients':
					// Pinned "Register DHCP leases" / "Register DHCP static mappings" (Dhcp\LeaseRegistration, DhcpRegistration) and
					// "Register connected OpenVPN clients" (Vpn\OpenVpn\ClientRegistration).
					if (isset($registration[$node->tagName]) || XmlFields::text($node) !== '') throw new InvalidArgumentException('Invalid DHCP registration setting.');
					$registration[$node->tagName] = true;
					break;
				case 'dnssec':
					if ($dnssec || XmlFields::text($node) !== '') throw new InvalidArgumentException('Invalid DNSSEC setting.');
					$dnssec = true;
					break;
				case 'edns':
					// "EDNS0 for the firewall's own lookups" concerns /etc/resolv.conf only (System\GeneralApply).
					if (XmlFields::text($node) !== '') throw new InvalidArgumentException('Invalid EDNS setting.');
					break;
				case 'enable':
					if ($enabled || XmlFields::text($node) !== '') {
						throw new InvalidArgumentException('Invalid resolver enable setting.');
					}
					$enabled = true;
					break;
				case 'active_interface':
					if ($listen !== null || !in_array($listen = XmlFields::text($node), ['lo0', 'lo0,lan'], true)) {
						throw new InvalidArgumentException('Resolver listeners must be loopback or loopback and LAN.');
					}
					break;
				case 'acls':
					$accessLists[] = AccessLists::fromXml($node);
					break;
				case 'hosts':
					HostOverrides::append($hosts, $node);
					break;
				case 'domainoverrides':
					DomainForwarders::append($zones, $node);
					break;
				case 'forward_tls_upstream':
					if ($tls || XmlFields::text($node) !== '') {
						throw new InvalidArgumentException('Invalid DNS over TLS setting.');
					}
					$tls = true;
					break;
				case 'forwarder':
					$address = self::address(XmlFields::text($node));
					$host = explode('#', $address, 2)[0];
					if (isset($addresses[$host]) || count($forwarders) >= self::MAX_FORWARDERS) {
						throw new InvalidArgumentException('Expected up to four distinct DNS forwarders.');
					}
					$addresses[$host] = true;
					$forwarders[] = $address;
					break;
				default:
					throw new InvalidArgumentException('Unsupported resolver setting.');
			}
		}
		ResolverOptions::checkTtls($options);
		return new self($enabled, $listen ?? 'lo0', $hosts, $forwarders, DomainForwarders::resolve($zones), $tls, $options, $accessLists, AccessLists::rules($accessLists), $dnssec,
			isset($registration['regdhcp']), isset($registration['regdhcpstatic']));
	}

	public function serviceSettings(): array {
		$selection = ['enabled' => $this->enabled, 'listenLan' => $this->listen === 'lo0,lan'];
		$identity = $this->dnssec ? $selection + ['dnssec' => true] : $selection;
		if ($this->registerLeases || $this->registerStatic) {
			$identity += ['regdhcp' => $this->registerLeases, 'regdhcpstatic' => $this->registerStatic];
		}
		return $selection + ['dnssec' => $this->dnssec, 'regdhcp' => $this->registerLeases, 'regdhcpstatic' => $this->registerStatic,
			'revision' => hash('sha256', json_encode($identity, JSON_THROW_ON_ERROR))];
	}

	/** General settings share this revision independently of advanced options and forwarding. */
	public static function replaceService(DOMDocument $doc, string $revision, bool $enabled, bool $listenLan, ?bool $dnssec = null,
		?bool $regdhcp = null, ?bool $regdhcpstatic = null): array {
		$before = self::fromDocument($doc)->serviceSettings();
		if (!hash_equals($before['revision'], $revision)) {
			throw new DomainException('The resolver service settings changed.');
		}
		$dnssec ??= $before['dnssec'];
		$regdhcp ??= $before['regdhcp'];
		$regdhcpstatic ??= $before['regdhcpstatic'];
		if ((($regdhcp && !$before['regdhcp']) || ($regdhcpstatic && !$before['regdhcpstatic']))
			&& !\FreeSense\Dhcp\ServerRelayExclusion::serverEnabled($doc, 4) && !\FreeSense\Dhcp\ServerRelayExclusion::serverEnabled($doc, 6)) {
			throw new \FreeSense\Validation\InvalidField('regdhcp', 'DHCP Server must be enabled for DHCP Registration to work in DNS Resolver.');
		}
		if ($before['regdhcp'] !== $regdhcp || $before['regdhcpstatic'] !== $regdhcpstatic) {
			$section = (new DOMXPath($doc))->query('/freesense/unbound')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('unbound'));
			$edit = new \FreeSense\Dhcp\XmlEdit($section);
			$edit->flag('regdhcp', $regdhcp);
			$edit->flag('regdhcpstatic', $regdhcpstatic);
		}
		if ($before['enabled'] === $enabled && $before['listenLan'] === $listenLan && $before['dnssec'] === $dnssec) {
			return self::fromDocument($doc)->serviceSettings();
		}
		$section = (new DOMXPath($doc))->query('/freesense/unbound')->item(0)
			?? $doc->documentElement->appendChild($doc->createElement('unbound'));
		foreach (XmlFields::elements($section) as $node) {
			if (in_array($node->tagName, ['enable', 'active_interface', 'dnssec'], true)) {
				$node->remove();
			}
		}
		if ($enabled) {
			$section->appendChild($doc->createElement('enable'));
		}
		if ($dnssec) $section->appendChild($doc->createElement('dnssec'));
		$section->appendChild($doc->createElement('active_interface', $listenLan ? 'lo0,lan' : 'lo0'));
		return self::fromDocument($doc)->serviceSettings();
	}

	public function forwarding(): array {
		return ['enabled' => $this->enabled, 'forwarders' => $this->forwarders, 'tls' => $this->tls,
			'revision' => hash('sha256', json_encode($this->tls ? [true, $this->forwarders] : $this->forwarders, JSON_THROW_ON_ERROR))];
	}

	public function checkUpstreams(array $localAddresses): void {
		foreach ($this->zones as $zone) {
			foreach ($zone['servers'] as $endpoint) {
				if (in_array(explode('@', $endpoint, 2)[0], $localAddresses, true)) {
					throw new InvalidArgumentException('A domain forwarder must be a separate host.');
				}
			}
		}
		foreach ($this->forwarders as $endpoint) {
			if (!in_array(explode('#', $endpoint, 2)[0], $localAddresses, true)) {
				continue;
			}
			throw new InvalidArgumentException('A DNS forwarder must be a separate host.');
		}
	}

	/** The caller holds the configuration writer lock. Only the forwarding settings participate in this revision. */
	public static function replaceForwarders(DOMDocument $doc, string $revision, array $forwarders, array $localAddresses, ?bool $tls = null): array {
		$settings = self::fromDocument($doc);
		$current = $settings->forwarding();
		if (!hash_equals($current['revision'], $revision)) {
			throw new DomainException('The saved upstreams have changed.');
		}
		$retainNames = $tls === null;
		$tls ??= $settings->tls;
		if ($tls === $settings->tls && $forwarders === $current['forwarders']) {
			$settings->checkUpstreams($localAddresses);
			return $current;
		}
		if (!array_is_list($forwarders) || count($forwarders) > self::MAX_FORWARDERS) {
			throw new InvalidArgumentException('Choose up to four DNS forwarders.');
		}
		$section = (new DOMXPath($doc))->query('/freesense/unbound')->item(0)
			?? $doc->documentElement->appendChild($doc->createElement('unbound'));
		foreach (XmlFields::elements($section) as $node) {
			if (in_array($node->tagName, ['forwarder', 'forward_tls_upstream'], true)) {
				$node->remove();
			}
		}
		if ($tls) {
			$section->appendChild($doc->createElement('forward_tls_upstream'));
		}
		$previousNames = [];
		if ($retainNames) {
			foreach ($settings->forwarders as $endpoint) {
				$parts = explode('#', $endpoint, 2);
				if (isset($parts[1])) {
					$previousNames[$parts[0]] = $endpoint;
				}
			}
		}
		foreach ($forwarders as $address) {
			if (!is_string($address)) {
				throw new InvalidArgumentException('Expected a DNS forwarder.');
			}
			$endpoint = self::address($address);
			$section->appendChild($doc->createElement('forwarder'))->textContent = $previousNames[$endpoint] ?? $endpoint;
		}
		$next = self::fromDocument($doc);
		$next->checkUpstreams($localAddresses);
		return $next->forwarding();
	}

	private static function address(string $input): string {
		if (!TextFormat::DnsEndpoint->accepts($input)) {
			throw new InvalidArgumentException('Expected a unicast IPv4 or routed IPv6 DNS upstream.');
		}
		[$address, $identity] = array_pad(explode('#', $input, 2), 2, null);
		return inet_ntop(inet_pton($address)) . ($identity === null ? '' : '#' . strtolower(rtrim($identity, '.')));
	}

}
