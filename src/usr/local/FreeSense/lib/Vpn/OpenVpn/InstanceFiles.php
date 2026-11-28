<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use DOMDocument;
use FreeSense\System\Certificates\PkiSection;
use RuntimeException;

/**
 * The files of one instance directory (/var/etc/openvpn/serverN or clientN): the rendered configuration, the CA chain,
 * revocation list, certificate and key, the static TLS or shared key, and the client credential files. `plan()` is pure;
 * `install()` writes the plan into a private root-owned directory with private files and removes files the plan dropped.
 */
final readonly class InstanceFiles {
	public const array MANAGED = ['config.ovpn', 'ca.pem', 'crl.pem', 'cert', 'key', 'tls-auth', 'tls-crypt', 'secret', 'up', 'proxy_auth'];

	public function __construct(private ConfigWriter $writer = new ConfigWriter(), private string $base = InstanceContext::BASE) {}

	/** The certificate facts the writer needs: whether a certificate and a revocation list will be written. */
	public static function context(OpenVpnEntry $entry, DOMDocument $document, InstanceContext $context): InstanceContext {
		$material = self::material($entry, $document);
		return new InstanceContext($context->instance, $context->localIpv4, $context->localIpv6, $context->mtu, $context->aliases,
			$context->learnDomain, $context->dhFile, isset($material['cert']), isset($material['crl.pem']), $context->bridgeIpv4,
			$context->bridgeMask, $context->track6Prefix);
	}

	/**
	 * @return array<string,string> file name => contents
	 */
	public function plan(OpenVpnEntry $entry, DOMDocument $document, InstanceContext $context): array {
		$files = self::material($entry, $document);
		$context = self::context($entry, $document, $context);
		$files['config.ovpn'] = $this->writer->render($entry, $context);
		if ($entry->kind === 'client' && ($entry->on('auth_user') || $entry->on('auth_pass')) && $entry->value('mode') === 'p2p_tls') {
			$up = $entry->on('auth_user') ? $entry->value('auth_user') . "\n" : '';
			if ($entry->on('auth_pass')) {
				$up .= $entry->value('auth_pass') . "\n";
			}
			if (!($entry->on('auth_user') && $entry->on('auth_pass'))) {
				$up .= "\n";
			}
			$files['up'] = $up;
		}
		if ($entry->kind === 'client' && $entry->on('proxy_addr') && $entry->value('proxy_authtype') !== 'none') {
			$files['proxy_auth'] = $entry->value('proxy_user') . "\n" . $entry->value('proxy_passwd') . "\n";
		}
		return $files;
	}

	/** @return array<string,string> */
	private static function material(OpenVpnEntry $entry, DOMDocument $document): array {
		$files = [];
		$key = static fn(string $value): string => base64_decode($value, true) ?: '';
		if ($entry->value('mode') === 'p2p_shared_key') {
			$files['secret'] = $key($entry->value('shared_key'));
			return $files;
		}
		$authorities = new PkiSection($document, 'ca');
		$chain = '';
		$seen = [];
		for ($refid = $entry->value('caref'); $refid !== '' && !isset($seen[$refid]); $refid = (string)($ca['caref'] ?? '')) {
			$seen[$refid] = true;
			$ca = $authorities->find($refid);
			if ($ca === null) {
				break;
			}
			$chain .= trim(PkiSection::pem($ca, 'crt')) . "\n";
		}
		$files['ca.pem'] = $chain;
		if ($entry->value('crlref') !== '') {
			$crl = (new PkiSection($document, 'crl'))->find($entry->value('crlref'));
			$text = $crl === null ? '' : trim(PkiSection::pem($crl, 'text'));
			if ($text !== '') {
				$files['crl.pem'] = $text . "\n";
			}
		}
		if ($entry->value('certref') !== '') {
			$cert = (new PkiSection($document, 'cert'))->find($entry->value('certref'));
			if ($cert !== null && PkiSection::pem($cert, 'crt') !== '' && PkiSection::pem($cert, 'prv') !== '') {
				$files['cert'] = trim(PkiSection::pem($cert, 'crt')) . "\n";
				$files['key'] = trim(PkiSection::pem($cert, 'prv')) . "\n";
			}
		}
		if ($entry->value('tls') !== '') {
			$files[$entry->value('tls_type') === 'crypt' ? 'tls-crypt' : 'tls-auth'] = $key($entry->value('tls'));
		}
		return $files;
	}

	/** Write the plan. Returns whether any file changed. */
	public function install(string $instance, array $files, bool $withCsc): bool {
		if (preg_match('/\A(?:server|client)[1-9][0-9]{0,4}\z/', $instance) !== 1) {
			throw new RuntimeException('Invalid OpenVPN instance name.');
		}
		self::directory($this->base, 0755);
		$directory = $this->base . '/' . $instance;
		self::directory($directory, 0700);
		if ($withCsc) {
			self::directory($directory . '/csc', 0755);
		}
		$changed = false;
		foreach (self::MANAGED as $name) {
			$path = $directory . '/' . $name;
			if (!array_key_exists($name, $files)) {
				if (is_file($path) && !is_link($path)) {
					unlink($path);
					$changed = true;
				}
				continue;
			}
			clearstatcache(true, $path);
			if (is_file($path) && !is_link($path) && fileowner($path) === 0 && (fileperms($path) & 0777) === 0600
				&& hash_file('sha256', $path) === hash('sha256', $files[$name])) {
				continue;
			}
			$temporary = tempnam($directory, '.' . $name . '.');
			if ($temporary === false || !chmod($temporary, 0600) || file_put_contents($temporary, $files[$name]) !== strlen($files[$name]) || !rename($temporary, $path)) {
				if (is_string($temporary) && is_file($temporary)) {
					unlink($temporary);
				}
				throw new RuntimeException('Cannot write the OpenVPN instance files.');
			}
			$changed = true;
		}
		return $changed;
	}

	/** Remove the instance directory and everything the instance kept in it. */
	public function remove(string $instance): void {
		$directory = $this->base . '/' . $instance;
		if (preg_match('/\A(?:server|client)[1-9][0-9]{0,4}\z/', $instance) !== 1 || !is_dir($directory) || is_link($directory)) {
			return;
		}
		foreach ([...(glob($directory . '/csc/*') ?: []), ...(glob($directory . '/*') ?: []), ...(glob($directory . '/.*') ?: [])] as $path) {
			if (is_file($path) || is_link($path) || (is_dir($path) === false && file_exists($path))) {
				unlink($path);
			}
		}
		@rmdir($directory . '/csc');
		@rmdir($directory);
	}

	/**
	 * Write the override files of one server's csc directory and remove the ones no override names any more.
	 * @param array<string,string> $files common name file => content
	 */
	public function installOverrides(int $vpnid, array $files): void {
		$directory = $this->base . '/server' . $vpnid . '/csc';
		if (!is_dir($directory) || is_link($directory)) {
			return;
		}
		foreach (glob($directory . '/*') ?: [] as $path) {
			if (!array_key_exists(basename($path), $files) && is_file($path)) {
				unlink($path);
			}
		}
		foreach ($files as $name => $content) {
			$path = $directory . '/' . $name;
			if (is_file($path) && !is_link($path) && hash_file('sha256', $path) === hash('sha256', $content)) {
				continue;
			}
			$temporary = tempnam($directory, '.csc.');
			if ($temporary === false || file_put_contents($temporary, $content) !== strlen($content) || !chmod($temporary, 0644) || !rename($temporary, $path)) {
				throw new RuntimeException('Cannot write the OpenVPN client specific override files.');
			}
		}
	}

	private static function directory(string $path, int $mode): void {
		if (is_link($path)) {
			throw new RuntimeException('The OpenVPN directory is a link.');
		}
		if (!is_dir($path) && !mkdir($path, $mode) && !is_dir($path)) {
			throw new RuntimeException('Cannot create the OpenVPN directory.');
		}
		if (fileowner($path) !== 0 || (fileperms($path) & 0777) !== $mode) {
			if (!chown($path, 0) || !chmod($path, $mode)) {
				throw new RuntimeException('Cannot secure the OpenVPN directory.');
			}
		}
	}
}
