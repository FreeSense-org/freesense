<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use DOMDocument;
use DomainException;
use FreeSense\Auth\SessionKeys;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\ProgramAvailability;
use FreeSense\Validation\InvalidField;

/**
 * System > User Manager > Settings: the pinned `system/webgui/session_timeout` (minutes of inactivity, 0 never), `authmode` (the
 * name of the server that signs users in, or "Local Database"), `shellauth` (console and SSH use the same server) and
 * `auth_refresh_time` (seconds an authentication result is cached). The pinned `pwhash` stays in the configuration untouched:
 * 2.0 hashes with bcrypt only. Other children of `webgui` are never changed.
 */
final readonly class WebGuiAuthSettings {
	public const int DEFAULT_TIMEOUT_MINUTES = SessionKeys::IDLE / 60;
	public const int MAX_TIMEOUT_MINUTES = 525600;
	public const int DEFAULT_REFRESH_SECONDS = 30;
	public const int MAX_REFRESH_SECONDS = 3600;

	public function __construct(public int $timeoutMinutes, public string $authmode, public bool $shellAuth, public int $refreshSeconds) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'system', 'webgui');
		$timeout = $section->text('session_timeout');
		$refresh = $section->text('auth_refresh_time');
		$mode = $section->text('authmode');
		return new self(
			$timeout !== null && preg_match('/\A(0|[1-9][0-9]{0,6})\z/', $timeout) === 1 && (int)$timeout <= self::MAX_TIMEOUT_MINUTES ? (int)$timeout : self::DEFAULT_TIMEOUT_MINUTES,
			$mode === null || $mode === '' ? AuthServers::LOCAL : $mode,
			$section->flag('shellauth'),
			$refresh !== null && preg_match('/\A(0|[1-9][0-9]{0,3})\z/', $refresh) === 1 && (int)$refresh <= self::MAX_REFRESH_SECONDS ? (int)$refresh : self::DEFAULT_REFRESH_SECONDS);
	}

	/** Seconds of inactivity after which a web session ends; 0 minutes turns the idle limit off (the absolute lifetime still applies). */
	public function idleSeconds(): int {
		return $this->timeoutMinutes === 0 ? PHP_INT_MAX >> 2 : $this->timeoutMinutes * 60;
	}

	/** @return array{session_timeout:int,authmode:string,shellauth:bool,auth_refresh_time:int} */
	public function view(): array {
		return ['session_timeout' => $this->timeoutMinutes, 'authmode' => $this->authmode, 'shellauth' => $this->shellAuth, 'auth_refresh_time' => $this->refreshSeconds];
	}

	/** @return array<string,mixed> */
	public static function draft(DOMDocument $document): array {
		$view = self::read($document)->view();
		return ['revision' => hash('sha256', json_encode($view, JSON_THROW_ON_ERROR))] + $view;
	}

	/**
	 * Validate, then write only the four elements this page owns.
	 * @param array<string,mixed> $fields session_timeout, authmode, shellauth, auth_refresh_time
	 * @return array<string,mixed> the new draft
	 * @throws InvalidField|DomainException
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields, AuthServers $servers, ?ProgramAvailability $programs = null): array {
		if (!hash_equals(self::draft($document)['revision'], $revision)) throw new DomainException('The user manager settings changed. Refresh before saving.');
		if ($fields['session_timeout'] < 0 || $fields['session_timeout'] > self::MAX_TIMEOUT_MINUTES) {
			throw new InvalidField('session_timeout', 'Enter 0 to ' . self::MAX_TIMEOUT_MINUTES . ' minutes.');
		}
		if ($fields['auth_refresh_time'] < 0 || $fields['auth_refresh_time'] > self::MAX_REFRESH_SECONDS) {
			throw new InvalidField('auth_refresh_time', 'The authentication refresh time must be between 0 and ' . self::MAX_REFRESH_SECONDS . ' seconds.');
		}
		$mode = (string)$fields['authmode'];
		$server = $mode === AuthServers::LOCAL ? null : $servers->find($document, $mode);
		if ($mode !== AuthServers::LOCAL && $server === null) throw new InvalidField('authmode', 'Choose the Local Database or one of the configured servers.');
		if ($server?->type() === 'radius' && $server->text('radius_auth_port') === '') {
			throw new InvalidField('authmode', 'The RADIUS server must offer the authentication service.');
		}
		if ($fields['shellauth'] === true && $server?->type() === 'ldap') {
			$missing = ($programs ?? new ProgramAvailability())->missing(ShellAuthPlan::LDAP_MODULES);
			if ($missing !== []) {
				throw new InvalidField('shellauth',
					'Shell authentication with LDAP needs pam_ldap, nss_ldap and pam_mkhomedir, which are not installed. Use a RADIUS server or the Local Database.');
			}
			if (trim($server->text('ldap_pam_groupdn')) === '') {
				throw new InvalidField('shellauth', 'Shell authentication with LDAP needs the shell authentication group DN of the server.');
			}
		}
		$section = ConfigSection::find($document, 'system', 'webgui');
		if (!$section->exists()) {
			if (ConfigSection::find($document, 'system')->exists()) {
				$section = ConfigSection::create($document, 'system', 'webgui');
			} else {
				throw new DomainException('The system configuration section is missing.');
			}
		}
		$section->set('session_timeout', (string)$fields['session_timeout']);
		$section->set('authmode', $mode);
		$section->setFlag('shellauth', $fields['shellauth'] === true);
		$section->set('auth_refresh_time', (string)$fields['auth_refresh_time']);
		return self::draft($document);
	}
}
