<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * Where each authority, certificate and CRL of a configuration is referenced: the web server, OpenVPN servers and clients, IPsec
 * phase 1 entries, LDAP authentication servers, users, and the authorities, certificates and CRLs that depend on an authority.
 * Only references that exist in the configuration are listed; a capability that is not configured adds nothing.
 */
final readonly class CertificateUsage {
	/** @var array<string,list<array{text:string,dependent:bool}>> reference => what uses it; a dependent is an object issued by the authority */
	private array $uses;

	public function __construct(DOMDocument $document) {
		$uses = [];
		$xpath = new DOMXPath($document);
		$add = static function (string $refid, string $text, bool $dependent = false) use (&$uses): void {
			$entry = ['text' => $text, 'dependent' => $dependent];
			if ($refid !== '' && !in_array($entry, $uses[$refid] ?? [], true)) {
				$uses[$refid][] = $entry;
			}
		};
		$text = static fn(DOMElement $node, string $name): string => trim($xpath->evaluate('string(' . $name . ')', $node));
		foreach ($xpath->query('/*/system/webgui') ?: [] as $node) {
			$add($text($node, 'ssl-certref'), 'Web server');
		}
		foreach (['openvpn/openvpn-server' => 'OpenVPN server', 'openvpn/openvpn-client' => 'OpenVPN client'] as $path => $label) {
			foreach ($xpath->query('/*/' . $path) ?: [] as $node) {
				$name = $label . ': ' . ($text($node, 'description') ?: $text($node, 'vpnid'));
				foreach (['caref', 'certref', 'crlref'] as $field) {
					$add($text($node, $field), $name);
				}
			}
		}
		foreach ($xpath->query('/*/ipsec/phase1') ?: [] as $node) {
			$name = 'IPsec: ' . ($text($node, 'descr') ?: $text($node, 'ikeid'));
			$add($text($node, 'caref'), $name);
			$add($text($node, 'certref'), $name);
		}
		foreach ($xpath->query('/*/system/authserver') ?: [] as $node) {
			$add($text($node, 'ldap_caref'), 'Authentication server: ' . $text($node, 'name'));
		}
		foreach ($xpath->query('/*/system/user') ?: [] as $node) {
			foreach ($xpath->query('cert', $node) ?: [] as $cert) {
				$add(trim($cert->textContent), 'User: ' . $text($node, 'name'));
			}
		}
		foreach ($xpath->query('/*/captiveportal/*') ?: [] as $node) {
			$add($text($node, 'certref'), 'Captive portal: ' . $node->tagName);
		}
		foreach ($xpath->query('/*/ca[caref]') ?: [] as $node) {
			$add($text($node, 'caref'), 'Intermediate authority: ' . $text($node, 'descr'), true);
		}
		foreach ($xpath->query('/*/cert[caref]') ?: [] as $node) {
			$add($text($node, 'caref'), 'Certificate: ' . $text($node, 'descr'), true);
		}
		foreach ($xpath->query('/*/crl') ?: [] as $node) {
			$add($text($node, 'caref'), 'Revocation list: ' . $text($node, 'descr'), true);
			foreach ($uses[$text($node, 'refid')] ?? [] as $use) {
				$add($text($node, 'caref'), $use['text']);
			}
		}
		$this->uses = $uses;
	}

	/**
	 * What references this object. A certificate authority also lists the objects it issued; with `$issued` false only the
	 * services and accounts that use it (or one of its revocation lists) are returned.
	 * @return list<string>
	 */
	public function of(string $refid, bool $issued = true): array {
		return array_values(array_map(static fn(array $use): string => $use['text'],
			array_filter($this->uses[$refid] ?? [], static fn(array $use): bool => $issued || !$use['dependent'])));
	}
}
