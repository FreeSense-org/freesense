<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;

/* Steps that fetch and install the base system, kernel and System packages into the mounted target with pkg. */
final readonly class PackageInstaller {
	/**
	 * The default package selection for an appliance: the minimal base set of FreeBSD, our patched kernel, the base programs
	 * the System calls, pkg, and the System with what it serves the WebUI with. The base packages are the official ones of the
	 * pinned revision; the few our patches change are repacked under the same names (build/build, stage base). Not
	 * FreeBSD-set-base: it pulls set-devel (clang, lld, lldb and every -dev package). pkg adds the base libraries these need
	 * (openssl-lib, libcasper, ...) from their required shared libraries; FreeSense-system pulls the stock php86 packages and
	 * the third-party daemons (kea, dpinger, radvd, dhcpcd, mpd5, openvpn, strongswan, ...).
	 */
	public const array DEFAULT_PACKAGES = ['FreeBSD-set-minimal', 'FreeBSD-kernel-freesense', 'FreeBSD-pf', 'FreeBSD-ssh',
		'FreeBSD-openssl', 'FreeBSD-ipfw', 'FreeBSD-hostapd', 'FreeBSD-bsnmp', 'FreeBSD-local-unbound', 'FreeBSD-ntp', 'FreeBSD-csh', 'pkg',
		'nginx-lite', 'fcgiwrap', 'FreeSense-system'];
	private const string REPOSITORY = 'FreeSense';
	private const string NAME = '/\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\z/D';

	public const string OPTIONAL_CONFIGURATION = '/usr/local/etc/pkg/repos/FreeSense-optional.conf';
	private const string KEY_DIRECTORY = '/usr/share/keys/freesense';

	/** The public key a signed installer medium carries. The installed system keeps it at the same path. */
	public const string MEDIA_KEY = self::KEY_DIRECTORY . '/pkg.pub';

	/** The trust root of the update channels (System\Update\TrustStore): the root key, its key set and the signature of the set. */
	public const array TRUST_FILES = ['root.pub', 'root.json', 'root.json.sig'];

	/**
	 * @param list<string> $packages
	 * @param ?string $fingerprint SHA-256 fingerprint of the repository signing key. Required for https repositories.
	 * @param ?string $publicKey file with the public key the repository is signed with (pkg signature_type "pubkey").
	 */
	public function __construct(private string $root, private string $url, private array $packages = self::DEFAULT_PACKAGES,
		private string $abi = 'FreeBSD:16:amd64', private string $configDirectory = '/tmp/fs-repos', private ?string $fingerprint = null,
		private ?string $publicKey = null) {
		if (preg_match('#\A(?:file:///|https://)[A-Za-z0-9._/:@+%-]{1,500}\z#D', $url) !== 1 || str_contains($url, '..')) {
			throw new InvalidArgumentException('The repository address must be a file:/// or https:// URL.');
		}
		if ($fingerprint !== null && preg_match('/\A[0-9a-f]{64}\z/D', $fingerprint) !== 1) {
			throw new InvalidArgumentException('The repository key fingerprint is 64 lower-case hex digits.');
		}
		if ($publicKey !== null && ($fingerprint !== null || preg_match('#\A(?:[A-Za-z]:)?(?:/[A-Za-z0-9_.-]+)+\z#D', $publicKey) !== 1
			|| str_contains($publicKey, '..') || !is_file($publicKey))) {
			throw new InvalidArgumentException('The repository public key is a file, used instead of a fingerprint.');
		}
		if ($fingerprint === null && str_starts_with($url, 'https://')) {
			// A network repository without a pinned key could serve anything. Only a repository on the media itself may be unsigned.
			throw new InvalidArgumentException('An https repository needs the fingerprint of its signing key.');
		}
		if ($packages === [] || !array_is_list($packages)) {
			throw new InvalidArgumentException('Choose at least one package.');
		}
		foreach ($packages as $package) {
			if (!is_string($package) || preg_match(self::NAME, $package) !== 1) {
				throw new InvalidArgumentException('Invalid package name.');
			}
		}
		if (preg_match('/\AFreeBSD:[0-9]{1,3}:[a-z0-9]{3,10}\z/D', $abi) !== 1) {
			throw new InvalidArgumentException('Invalid package ABI.');
		}
	}

	/**
	 * The key to verify the repository on the installer medium with: the medium carries one when its repository is signed.
	 * A fingerprint given for the repository takes its place.
	 */
	public static function mediaKey(string $url, ?string $fingerprint, string $key = self::MEDIA_KEY): ?string {
		return $fingerprint === null && str_starts_with($url, 'file:///media/') && is_file($key) ? $key : null;
	}

	public function repositoryConfiguration(): string {
		$signature = match (true) {
			// pkg opens this path on the running system, not under --rootdir.
			$this->publicKey !== null => 'signature_type: "pubkey",' . "\n\t" . 'pubkey: "' . $this->publicKey . '"',
			$this->fingerprint !== null => 'signature_type: "fingerprints",' . "\n\t" . 'fingerprints: "' . self::KEY_DIRECTORY . '"',
			default => 'signature_type: "none"',
		};
		return self::REPOSITORY . ": {\n\turl: \"{$this->url}\",\n\t$signature,\n\tenabled: yes\n}\n";
	}

	/**
	 * pkg reads fingerprint files relative to the target root, so the trusted key is written there before anything is fetched.
	 * The public key of a signed medium is written too: the installed system verifies later repositories with it. So is the
	 * trust root that sits beside it on the medium: without it the installed system cannot verify an update channel.
	 * @return array<string, string> path under the target root => content
	 */
	public function keyFiles(): array {
		if ($this->publicKey !== null) {
			$files = [self::MEDIA_KEY => self::readFile($this->publicKey, 'the repository public key')];
			foreach (self::TRUST_FILES as $name) {
				$files[self::KEY_DIRECTORY . '/' . $name] = self::readFile(dirname($this->publicKey) . '/' . $name, "the trust root file $name");
			}
			return $files;
		}
		if ($this->fingerprint === null) {
			return [];
		}
		return [self::KEY_DIRECTORY . '/trusted/freesense' => "function: sha256\nfingerprint: {$this->fingerprint}\n"];
	}

	private static function readFile(string $path, string $what): string {
		$content = is_file($path) ? file_get_contents($path) : false;
		if (!is_string($content) || $content === '') {
			throw new \RuntimeException("Cannot read $what.");
		}
		return $content;
	}

	/** Only a qualified amd64 medium carries the digest of the published, signed Optional Package catalogue archive. */
	public function installedRepositoryFiles(): array {
		$files = $this->keyFiles();
		if ($this->publicKey === null || $this->url !== 'file:///media/repo' || $this->abi !== 'FreeBSD:16:amd64') {
			return $files;
		}
		$marker = $this->publicKey . '.optional';
		if (!file_exists($marker)) {
			return $files;
		}
		$digest = file_get_contents($marker, length: 65);
		if ($digest === false) {
			throw new \RuntimeException('Cannot read the Optional Package snapshot on the installer medium.');
		}
		$files[self::OPTIONAL_CONFIGURATION] = self::optionalRepositoryConfiguration($digest);
		return $files;
	}

	public static function optionalRepositoryConfiguration(string $digest): string {
		if (!preg_match('/\A[a-f0-9]{64}\z/D', $digest)) {
			throw new InvalidArgumentException('Invalid signed Optional Package snapshot.');
		}
		$url = "https://pkg2.freesense.org/v2/optional/$digest/amd64/";
		return "FreeSense-optional: {\n\turl: \"$url\",\n\tsignature_type: \"pubkey\",\n\tpubkey: \"" . self::MEDIA_KEY . "\",\n\tenabled: yes\n}\n";
	}

	public function configurationPath(): string {
		return $this->configDirectory . '/' . self::REPOSITORY . '.conf';
	}

	/** @return list<InstallStep> */
	public function steps(): array {
		$pkg = ['pkg-static', '--rootdir', $this->root, '--repo-conf-dir', $this->configDirectory, '-o', 'IGNORE_OSVERSION=yes', '-o', 'ABI=' . $this->abi];
		return [
			new InstallStep('Create the package scratch directory', ['mkdir', '-p', $this->root . '/tmp']),
			new InstallStep('Update the package catalogue', [...$pkg, 'update', '-f']),
			new InstallStep('Download the packages', [...$pkg, 'install', '-F', '-y', '-r', self::REPOSITORY, ...$this->packages]),
			new InstallStep('Install the packages', [...$pkg, 'install', '-y', '-r', self::REPOSITORY, ...$this->packages]),
		];
	}
}
