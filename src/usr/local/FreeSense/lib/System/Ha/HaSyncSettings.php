<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use DOMDocument;
use DomainException;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * System > High Availability Sync settings, kept in the pinned `hasync` section under the pinned element names:
 * pfsyncenabled, pfsyncinterface, pfhostid, pfsyncpeerip, synchronizetoip, synctlsinsecure, syncpeerpin, username,
 * password, adminsync and one `synchronize*` flag per section. Only these elements are read and written.
 * The password is never part of a view: the view says whether one is stored.
 */
final readonly class HaSyncSettings {
	public const int MAX_USER = 64;
	public const int MAX_PASSWORD = 128;

	/** @param list<string> $sections the enabled `synchronize*` flags */
	public function __construct(public bool $pfsyncEnabled, public string $pfsyncInterface, public string $pfHostId, public string $pfsyncPeerIp,
		public string $syncToIp, public bool $tlsInsecure, public string $peerPin, public string $username, public string $password,
		public bool $adminSync, public array $sections) {}

	public static function read(DOMDocument $document, ?SyncSections $catalogue = null): self {
		$catalogue ??= SyncSections::standard();
		$section = ConfigSection::find($document, 'hasync');
		$enabled = [];
		foreach ($catalogue->all() as $flag => $unused) {
			if ($section->flag($flag)) {
				$enabled[] = $flag;
			}
		}
		return new self($section->flag('pfsyncenabled'), (string)$section->text('pfsyncinterface'), (string)$section->text('pfhostid'), (string)$section->text('pfsyncpeerip'),
			(string)$section->text('synchronizetoip'), $section->flag('synctlsinsecure'), self::normalizePin((string)$section->text('syncpeerpin')),
			(string)$section->text('username'), (string)$section->text('password'), $section->flag('adminsync'), $enabled);
	}

	/** Configuration sync is on when a target address is saved. */
	public function syncEnabled(): bool {
		return $this->syncToIp !== '';
	}

	/** Lower-case hexadecimal without separators, or '' when empty or malformed. */
	public static function normalizePin(string $text): string {
		return TextFormat::FingerprintOrEmpty->accepts($text) ? strtolower(str_replace(':', '', $text)) : '';
	}

	/** @return array<string,mixed> */
	public function view(): array {
		$view = ['pfsyncenabled' => $this->pfsyncEnabled, 'pfsyncinterface' => $this->pfsyncInterface, 'pfhostid' => $this->pfHostId, 'pfsyncpeerip' => $this->pfsyncPeerIp,
			'synchronizetoip' => $this->syncToIp, 'synctlsinsecure' => $this->tlsInsecure, 'syncpeerpin' => $this->peerPin, 'username' => $this->username,
			'passwordSet' => $this->password !== '', 'adminsync' => $this->adminSync];
		foreach (SyncSections::standard()->all() as $flag => $unused) {
			$view[$flag] = in_array($flag, $this->sections, true);
		}
		return $view;
	}

	/** @return array<string,mixed> the view and the revision of what is stored (the password counts through a digest only) */
	public static function draft(DOMDocument $document): array {
		$settings = self::read($document);
		return ['revision' => hash('sha256', json_encode([$settings->view(), hash('sha256', $settings->password)], JSON_THROW_ON_ERROR))] + $settings->view();
	}

	/**
	 * Validate every value, then write only the elements this page owns.
	 * @param array<string,mixed> $fields the submitted values; `password` is kept when empty
	 * @param list<string> $roles the assigned interface roles pfsync may use
	 * @return array<string,mixed> the new draft
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields, array $roles): array {
		if (!hash_equals(self::draft($document)['revision'], $revision)) {
			throw new DomainException('The high availability settings changed. Refresh before saving.');
		}
		self::validate($fields, $roles);
		$section = ConfigSection::create($document, 'hasync');
		if ($fields['synchronizetoip'] !== '' && $fields['password'] === '' && (string)$section->text('password') === '') {
			throw new InvalidField('password', 'Enter the password of the user on the other firewall.');
		}
		$section->setFlag('pfsyncenabled', $fields['pfsyncenabled'] === true);
		$section->setOrRemove('pfsyncinterface', $fields['pfsyncinterface']);
		$section->setOrRemove('pfhostid', strtolower($fields['pfhostid']));
		$section->setOrRemove('pfsyncpeerip', $fields['pfsyncpeerip']);
		$section->setOrRemove('synchronizetoip', $fields['synchronizetoip']);
		$section->setFlag('synctlsinsecure', $fields['synctlsinsecure'] === true);
		$section->setOrRemove('syncpeerpin', self::normalizePin($fields['syncpeerpin']));
		$section->setOrRemove('username', $fields['username']);
		if ($fields['synchronizetoip'] === '') {
			$section->remove('password');
			$section->remove('new_password');
		} elseif ($fields['password'] !== '') {
			$section->set('password', $fields['password']);
			$section->remove('new_password');
		}
		$section->setFlag('adminsync', $fields['adminsync'] === true);
		foreach (SyncSections::standard()->all() as $flag => $unused) {
			$section->setFlag($flag, ($fields[$flag] ?? false) === true);
		}
		return self::draft($document);
	}

	/**
	 * @param array<string,mixed> $fields
	 * @param list<string> $roles
	 */
	public static function validate(array $fields, array $roles): void {
		$must = static function (string $field, TextFormat $format, string $message) use ($fields): void {
			if (!is_string($fields[$field] ?? null) || !$format->accepts($fields[$field])) {
				throw new InvalidField($field, $message);
			}
		};
		$must('pfhostid', TextFormat::PfHostIdOrEmpty, 'Use up to 8 hexadecimal digits that are not all zero, or leave it empty.');
		$must('pfsyncpeerip', TextFormat::Ipv4OrEmpty, 'Enter an IPv4 address, or leave it empty for multicast.');
		$must('synchronizetoip', TextFormat::IpOrEmpty, 'Enter the IP address of the other firewall, or leave it empty.');
		$must('syncpeerpin', TextFormat::FingerprintOrEmpty, 'Enter 64 hexadecimal digits (a SHA-256 fingerprint), or leave it empty.');
		if ($fields['pfsyncenabled'] === true && $fields['pfsyncinterface'] === '') {
			throw new InvalidField('pfsyncinterface', 'Choose the interface that carries the state updates.');
		}
		if ($fields['pfsyncinterface'] !== '' && !in_array($fields['pfsyncinterface'], $roles, true)) {
			throw new InvalidField('pfsyncinterface', 'Choose one of the assigned interfaces.');
		}
		if ($fields['pfsyncpeerip'] !== '' && $fields['pfsyncenabled'] !== true) {
			throw new InvalidField('pfsyncpeerip', 'The peer address applies only when state synchronization is on.');
		}
		$target = $fields['synchronizetoip'];
		if ($target !== '') {
			if (in_array($target, ['0.0.0.0', '::', '127.0.0.1', '::1'], true)) {
				throw new InvalidField('synchronizetoip', 'This is not the address of another firewall.');
			}
			if ($fields['username'] === '' || preg_match('/\A[^\p{C}:\/\\\\]{1,' . self::MAX_USER . '}\z/u', $fields['username']) !== 1) {
				throw new InvalidField('username', 'Enter the user name on the other firewall.');
			}
			if (strlen($fields['password']) > self::MAX_PASSWORD || preg_match('/\A[^\p{Cc}]*\z/u', $fields['password']) !== 1) {
				throw new InvalidField('password', 'The password is too long or holds control characters.');
			}
			if ($fields['synctlsinsecure'] === true && $fields['syncpeerpin'] !== '') {
				throw new InvalidField('synctlsinsecure', 'A fingerprint is set, so the certificate is always checked. Clear one of them.');
			}
		} elseif ($fields['username'] !== '' || $fields['syncpeerpin'] !== '') {
			throw new InvalidField('synchronizetoip', 'Enter the address of the other firewall, or clear the user name and fingerprint.');
		}
	}
}
