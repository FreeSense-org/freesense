<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\Certificates\X509Info;
use InvalidArgumentException;

/**
 * The choices of the OpenVPN editors that depend on the configuration: interfaces and virtual IPs to bind to, bridge
 * interfaces, certificate authorities, certificates (server certificates first), revocation lists, authentication
 * backends and the TLS servers an override can be limited to. Read once per request from the authorized document.
 */
final readonly class EditorOptions {
	/** @var array<string,string> */
	public array $interfaces;
	/** @var array<string,string> */
	public array $bridges;
	/** @var array<string,string> */
	public array $authorities;
	/** @var array<string,array{label:string,server:bool}> */
	public array $certificates;
	/** @var array<string,string> */
	public array $revocations;
	/** @var array<string,string> */
	public array $authServers;
	/** @var array<string,string> */
	public array $tlsServers;
	/** @var array<string,string> */
	public array $roles;

	public function __construct(DOMDocument $document, public CryptoCatalog $crypto = new CryptoCatalog()) {
		$path = new DOMXPath($document);
		$roles = [];
		foreach ($path->query('/*/interfaces/*') ?: [] as $node) {
			if ($node instanceof \DOMElement && preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $node->tagName) === 1) {
				$description = trim($path->evaluate('string(descr)', $node));
				$roles[$node->tagName] = $description !== '' ? $description : strtoupper($node->tagName);
			}
		}
		$this->roles = $roles;
		$interfaces = $roles;
		try {
			foreach (VirtualIps::draft($document)['addresses'] as $vip) {
				$interfaces[$vip['role'] . '|' . $vip['address']] = $vip['address'] . (($vip['description'] ?? '') !== '' ? ' (' . $vip['description'] . ')' : '');
			}
		} catch (InvalidArgumentException | \DomainException) {
		}
		// Gateway groups as "GW Group <name>" (stored by name, as in 1.2), then localhost and any.
		$interfaces += GatewayGroupListen::choices($document);
		$interfaces['lo0'] = 'Localhost';
		$interfaces['any'] = 'any';
		$this->interfaces = $interfaces;
		$this->bridges = ['none' => 'none'] + $roles;
		$authorities = [];
		foreach ((new PkiSection($document, 'ca'))->all() as $ca) {
			$authorities[(string)$ca['refid']] = (string)($ca['descr'] ?? $ca['refid']);
		}
		$this->authorities = $authorities;
		$certificates = [];
		foreach ((new PkiSection($document, 'cert'))->all() as $cert) {
			$pem = PkiSection::pem($cert, 'crt');
			if ($pem === '' || PkiSection::pem($cert, 'prv') === '') {
				continue;
			}
			try {
				$info = X509Info::fromPem($pem);
			} catch (InvalidArgumentException) {
				continue;
			}
			if ($info->isCa) {
				continue;
			}
			$ca = $authorities[(string)($cert['caref'] ?? '')] ?? null;
			$label = (string)($cert['descr'] ?? $cert['refid']) . ($ca !== null ? ' (CA: ' . $ca . ')' : '');
			$certificates[(string)$cert['refid']] = ['label' => $label, 'server' => $info->purpose === 'server'];
		}
		uasort($certificates, static fn(array $a, array $b): int => (int)$b['server'] <=> (int)$a['server']);
		$this->certificates = $certificates;
		$revocations = [];
		foreach ((new PkiSection($document, 'crl'))->all() as $crl) {
			$ca = $authorities[(string)($crl['caref'] ?? '')] ?? null;
			$revocations[(string)$crl['refid']] = (string)($crl['descr'] ?? $crl['refid']) . ($ca !== null ? ' (CA: ' . $ca . ')' : '');
		}
		$this->revocations = $revocations;
		$auth = [AuthServers::LOCAL => AuthServers::LOCAL];
		foreach ((new AuthServers(new ConfiguredCaRefids()))->names($document) as $name) {
			$auth[$name] = $name;
		}
		$this->authServers = $auth;
		$servers = [];
		foreach ((new OpenVpnSection($document))->entries('server') as $server) {
			if ($server->isTlsServer()) {
				$servers[(string)$server->vpnid()] = 'OpenVPN Server ' . $server->vpnid() . ': ' . $server->value('description');
			}
		}
		$this->tlsServers = $servers;
	}

	/** @return array<string,mixed> the choices as the editors' page data */
	public function toArray(): array {
		return ['interfaces' => $this->interfaces, 'bridges' => $this->bridges, 'authorities' => $this->authorities,
			'certificates' => array_map(static fn(array $c): array => $c, $this->certificates), 'revocations' => $this->revocations,
			'authServers' => $this->authServers, 'tlsServers' => $this->tlsServers, 'roles' => $this->roles,
			'ciphers' => $this->crypto->ciphers(), 'digests' => $this->crypto->digests(), 'curves' => $this->crypto->curves()];
	}
}
