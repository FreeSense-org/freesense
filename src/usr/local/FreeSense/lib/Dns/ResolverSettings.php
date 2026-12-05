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

	private function __construct(public bool $enabled, public array $listen, public array $hosts, public array $forwarders, public array $zones,
		public bool $tls = false, public array $options = [], public array $accessLists = [], public array $accessRules = [],
		public bool $dnssec = false,
		public bool $registerLeases = false, public bool $registerStatic = false,
		public array $outgoing = [ResolverInterfaces::ALL], public bool $strictOutgoing = false,
		public ResolverListener $listener = new ResolverListener(), public string $customOptions = '', public bool $registerClients = false,
		public ?array $dns64 = null, public bool $forwardSystem = false) {}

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
			return new self(false, [ResolverInterfaces::LOCALHOST], [], [], []);
		}
		$enabled = false;
		$listen = $outgoing = null;
		$strictOutgoing = false;
		$hosts = [];
		$forwarders = [];
		$accessLists = [];
		$zones = [];
		$dnssec = false;
		$tls = false;
		$addresses = [];
		$options = [];
		$registration = [];
		$listener = [];
		$custom = '';
		$dns64 = null;
		$forwardSystem = false;
		foreach (XmlFields::elements($section) as $node) {
			if (ResolverOptions::isFlag($node->tagName) || isset(ResolverOptions::TUNING[$node->tagName])) {
				if (isset($options[$node->tagName])) {
					throw new InvalidArgumentException('Invalid or repeated advanced resolver option.');
				}
				$options[$node->tagName] = ResolverOptions::parse($node->tagName, XmlFields::text($node));
				continue;
			}
			if (in_array($node->tagName, ResolverListener::ELEMENTS, true)) {
				if (isset($listener[$node->tagName])) {
					throw new InvalidArgumentException('Repeated resolver setting.');
				}
				$listener[$node->tagName] = XmlFields::text($node);
				continue;
			}
			switch ($node->tagName) {
				case 'custom_options':
					$custom = base64_decode(XmlFields::text($node), true);
					if ($custom === false) throw new InvalidArgumentException('The stored custom options are not readable.');
					// Stored text is checked again: it is only ever written from the accepted tokens.
					ResolverCustomOptions::lines($custom);
					break;
				case 'dns64':
					if ($dns64 !== null) throw new InvalidArgumentException('Repeated DNS64 setting.');
					$dns64 = ResolverOptions::dns64($node);
					break;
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
					if ($listen !== null) throw new InvalidArgumentException('Repeated resolver network interfaces.');
					$listen = ResolverInterfaces::parse(XmlFields::text($node));
					break;
				case 'outgoing_interface':
					if ($outgoing !== null) throw new InvalidArgumentException('Repeated resolver outgoing network interfaces.');
					$outgoing = ResolverInterfaces::parse(XmlFields::text($node));
					break;
				case 'strictout':
					if ($strictOutgoing || XmlFields::text($node) !== '') throw new InvalidArgumentException('Invalid strict outgoing setting.');
					$strictOutgoing = true;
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
				case 'forwarding':
					// The pinned "Enable Forwarding Mode": forward to the System DNS servers (saved and learned, ResolverConfig).
					if ($forwardSystem || XmlFields::text($node) !== '') {
						throw new InvalidArgumentException('Invalid forwarding mode setting.');
					}
					$forwardSystem = true;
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
		// Without a saved selection the resolver serves the firewall only; 1.2 files are converted with their selection.
		return new self($enabled, $listen ?? [ResolverInterfaces::LOCALHOST], $hosts, $forwarders, DomainForwarders::resolve($zones), $tls, $options,
			$accessLists, AccessLists::rules($accessLists), $dnssec, isset($registration['regdhcp']), isset($registration['regdhcpstatic']),
			$outgoing ?? [ResolverInterfaces::ALL], $strictOutgoing, ResolverListener::fromElements($listener), $custom,
			isset($registration['regovpnclients']), $dns64, $forwardSystem);
	}

	/** Whether clients of the interface reach the resolver on an address of that interface. */
	public function listensOn(string $role): bool {
		return in_array(ResolverInterfaces::ALL, $this->listen, true) || in_array($role, $this->listen, true);
	}

	public function serviceSettings(): array {
		$selection = ['enabled' => $this->enabled, 'interfaces' => $this->listen, 'outgoing' => $this->outgoing, 'strictout' => $this->strictOutgoing];
		$identity = $this->dnssec ? $selection + ['dnssec' => true] : $selection;
		if ($this->registerLeases || $this->registerStatic) {
			$identity += ['regdhcp' => $this->registerLeases, 'regdhcpstatic' => $this->registerStatic];
		}
		$listener = $this->listener->values();
		if ($this->listener != new ResolverListener() || $this->registerClients) {
			$identity += ['listener' => $listener, 'regovpnclients' => $this->registerClients];
		}
		return $selection + ['dnssec' => $this->dnssec, 'regdhcp' => $this->registerLeases, 'regdhcpstatic' => $this->registerStatic,
			'regovpnclients' => $this->registerClients] + $listener + ['revision' => hash('sha256', json_encode($identity, JSON_THROW_ON_ERROR))];
	}

	/** General settings share this revision independently of advanced options and forwarding. Omitted choices are kept. */
	public static function replaceService(DOMDocument $doc, string $revision, bool $enabled, array $interfaces, ?bool $dnssec = null,
		?bool $regdhcp = null, ?bool $regdhcpstatic = null, ?array $outgoing = null, ?bool $strictout = null, array $extra = []): array {
		$before = self::fromDocument($doc)->serviceSettings();
		if (!hash_equals($before['revision'], $revision)) {
			throw new DomainException('The resolver service settings changed.');
		}
		$dnssec ??= $before['dnssec'];
		$regdhcp ??= $before['regdhcp'];
		$regdhcpstatic ??= $before['regdhcpstatic'];
		$outgoing ??= $before['outgoing'];
		$strictout ??= $before['strictout'];
		foreach (['interfaces' => $interfaces, 'outgoing' => $outgoing] as $field => $list) {
			if ($list === [] || !array_all($list, static fn(mixed $entry): bool => is_string($entry) && ResolverInterfaces::valid($entry))
				|| count(array_unique($list)) !== count($list)) {
				throw new \FreeSense\Validation\InvalidField($field, $field === 'interfaces'
					? 'One or more Network Interfaces must be selected for binding.' : 'One or more Outgoing Network Interfaces must be selected.');
			}
		}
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
		self::replaceListener($doc, $before, $extra);
		if ($before['enabled'] === $enabled && $before['interfaces'] === $interfaces && $before['outgoing'] === $outgoing
			&& $before['strictout'] === $strictout && $before['dnssec'] === $dnssec) {
			return self::fromDocument($doc)->serviceSettings();
		}
		$section = (new DOMXPath($doc))->query('/freesense/unbound')->item(0)
			?? $doc->documentElement->appendChild($doc->createElement('unbound'));
		foreach (XmlFields::elements($section) as $node) {
			if (in_array($node->tagName, ['enable', 'active_interface', 'outgoing_interface', 'strictout', 'dnssec'], true)) {
				$node->remove();
			}
		}
		foreach (['enable' => $enabled, 'dnssec' => $dnssec, 'strictout' => $strictout] as $name => $set) {
			if ($set) $section->appendChild($doc->createElement($name));
		}
		$section->appendChild($doc->createElement('active_interface', implode(',', $interfaces)));
		$section->appendChild($doc->createElement('outgoing_interface', implode(',', $outgoing)));
		return self::fromDocument($doc)->serviceSettings();
	}

	/** The optional General Settings of ResolverListener and the OpenVPN client registration; omitted values are kept. */
	private static function replaceListener(DOMDocument $doc, array $before, array $extra): void {
		$names = ['port' => 'port', 'tls' => 'enablessl', 'certificate' => 'sslcertref', 'tlsPort' => 'tlsport',
			'zoneType' => 'system_domain_local_zone_type', 'regovpnclients' => 'regovpnclients'];
		$changes = array_filter(array_intersect_key($extra, $names), static fn(mixed $value, string $name): bool => $value !== $before[$name], ARRAY_FILTER_USE_BOTH);
		if ($changes === []) {
			return;
		}
		$section = self::section($doc) ?? $doc->documentElement->appendChild($doc->createElement('unbound'));
		$edit = new \FreeSense\Dhcp\XmlEdit($section);
		foreach ($changes as $name => $value) {
			if (is_bool($value)) {
				$edit->flag($names[$name], $value);
			} else {
				$edit->text($names[$name], $value === '' || ($name === 'zoneType' && $value === 'transparent') ? null : $value);
			}
		}
		$next = self::fromDocument($doc)->listener;
		if ($next->tls) {
			$next->material($doc);
		}
	}

	public function forwarding(): array {
		$identity = $this->tls ? [true, $this->forwarders] : $this->forwarders;
		return ['enabled' => $this->enabled, 'forwarders' => $this->forwarders, 'tls' => $this->tls, 'system' => $this->forwardSystem,
			'revision' => hash('sha256', json_encode($this->forwardSystem ? ['system', $identity] : $identity, JSON_THROW_ON_ERROR))];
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
	public static function replaceForwarders(DOMDocument $doc, string $revision, array $forwarders, array $localAddresses, ?bool $tls = null, ?bool $system = null): array {
		$settings = self::fromDocument($doc);
		$current = $settings->forwarding();
		if (!hash_equals($current['revision'], $revision)) {
			throw new DomainException('The saved upstreams have changed.');
		}
		$retainNames = $tls === null;
		$tls ??= $settings->tls;
		$system ??= $settings->forwardSystem;
		if ($tls === $settings->tls && $system === $settings->forwardSystem && $forwarders === $current['forwarders']) {
			$settings->checkUpstreams($localAddresses);
			return $current;
		}
		if (!array_is_list($forwarders) || count($forwarders) > self::MAX_FORWARDERS) {
			throw new InvalidArgumentException('Choose up to four DNS forwarders.');
		}
		$section = (new DOMXPath($doc))->query('/freesense/unbound')->item(0)
			?? $doc->documentElement->appendChild($doc->createElement('unbound'));
		foreach (XmlFields::elements($section) as $node) {
			if (in_array($node->tagName, ['forwarder', 'forward_tls_upstream', 'forwarding'], true)) {
				$node->remove();
			}
		}
		if ($system) {
			$section->appendChild($doc->createElement('forwarding'));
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
