<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Admin;

use DOMDocument;
use DomainException;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Management\WebUiSettings;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\Certificates\ServerChain;
use FreeSense\System\Ssh\SerialConsoleSettings;
use FreeSense\System\Ssh\SshdSettings;
use FreeSense\System\Ssh\SshGuardSettings;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * Everything System > Advanced > Admin Access owns in the configuration, under the pinned 1.2 element names. Saving
 * validates every value first and writes only the elements whose value changed; the dropped options of the pinned page
 * (protocol, redirect, OCSP, worker count, login autocomplete, referer check, roaming) and every other section stay exactly
 * as they were. The TCP port (kept in `lan_webui/port`) and the certificate (`webgui/ssl-certref`) of the WebUI listener are chosen here as in 1.2; the form applies a port change through the confirmed firewall permit.
 */
final class AdminAccessConfig {
	public const int MAX_NAMES = 32;
	public const array FLAGS = [
		'webgui-login-messages' => ['webgui', 'quietlogin'], 'pagenamefirst' => ['webgui', 'pagenamefirst'],
		'webgui-api-key-sign-in' => ['webgui', 'apikeysignin'], 'noantilockout' => ['webgui', 'noantilockout'],
		'nodnsrebindcheck' => ['webgui', 'nodnsrebindcheck'], 'webgui-hsts' => ['webgui', 'disablehsts'],
		'enablesshd' => ['ssh', 'enable'], 'sshdagentforwarding' => ['ssh', 'sshdagentforwarding'],
		'enableserial' => [null, 'enableserial'], 'disableconsolemenu' => [null, 'disableconsolemenu'],
	];
	private const array GUARD = ['sshguard_threshold' => ['sshguard_threshold', SshGuardSettings::DEFAULT_THRESHOLD],
		'sshguard_blocktime' => ['sshguard_blocktime', SshGuardSettings::DEFAULT_BLOCK_TIME],
		'sshguard_detection_time' => ['sshguard_detection_time', SshGuardSettings::DEFAULT_DETECTION_TIME]];

	/** The saved values with the pinned defaults filled in, before any default derived from the running system. */
	public static function stored(DOMDocument $document): array {
		$sections = ['webgui' => ConfigSection::find($document, 'system', 'webgui'), 'ssh' => ConfigSection::find($document, 'system', 'ssh'),
			'' => ConfigSection::find($document, 'system')];
		$values = [];
		foreach (self::FLAGS as $field => [$section, $element]) {
			$values[$field] = $sections[$section ?? '']->flag($element);
		}
		$values['althostnames'] = self::words($sections['webgui']->text('althostnames'));
		$values['webguiport'] = self::listenerPort($document);
		$values['ssl-certref'] = ServerChain::webUiReference($document);
		$values['sshport'] = self::number($sections['ssh']->text('port'), SshdSettings::DEFAULT_PORT, 65535);
		$authentication = $sections['ssh']->text('sshdkeyonly');
		$values['sshdkeyonly'] = in_array($authentication, SshdSettings::AUTHENTICATION, true) ? $authentication : SshdSettings::PASSWORD_OR_KEY;
		foreach (self::GUARD as $field => [$element, $default]) {
			$values[$field] = self::number($sections['']->text($element), $default, SshGuardSettings::MAX_VALUE);
		}
		$values['sshguard_whitelist'] = self::words($sections['']->text('sshguard_whitelist'));
		$speed = $sections['']->text('serialspeed');
		$values['serialspeed'] = in_array($speed, SerialConsoleSettings::SPEEDS, true) ? $speed : SerialConsoleSettings::SPEEDS[0];
		$primary = $sections['']->text('primaryconsole');
		$values['primaryconsole'] = in_array($primary, SerialConsoleSettings::PRIMARY, true) ? $primary : '';
		return $values;
	}

	/** The page values: the stored ones, the effective primary console, and read-only facts about the HTTPS listener. */
	public static function view(DOMDocument $document, string $activePrimary): array {
		$stored = self::stored($document);
		$view = ['revision' => self::revision($stored)] + $stored;
		$view['primaryconsole'] = $stored['primaryconsole'] === '' ? $activePrimary : $stored['primaryconsole'];
		$view['webguiPort'] = self::listenerPort($document);
		$view['lockoutInterface'] = ConfigSection::find($document, 'interfaces', 'lan')->exists() ? 'LAN' : 'WAN';
		return $view;
	}

	public static function revision(array $stored): string {
		return hash('sha256', json_encode($stored, JSON_THROW_ON_ERROR));
	}

	public static function sshd(array $stored): SshdSettings {
		return new SshdSettings($stored['enablesshd'], $stored['sshport'], $stored['sshdkeyonly'], $stored['sshdagentforwarding']);
	}

	public static function sshGuard(array $stored): SshGuardSettings {
		return new SshGuardSettings($stored['sshguard_threshold'], $stored['sshguard_blocktime'], $stored['sshguard_detection_time'], $stored['sshguard_whitelist']);
	}

	public static function serial(array $stored, string $activePrimary): SerialConsoleSettings {
		return new SerialConsoleSettings($stored['enableserial'], $stored['serialspeed'], $stored['primaryconsole'] === '' ? $activePrimary : $stored['primaryconsole']);
	}

	public static function listenerPort(DOMDocument $document): int {
		try {
			return WebUiSettings::resolve($document)->port;
		} catch (\Throwable) {
			return WebUiSettings::DEFAULT_PORT;
		}
	}

	/**
	 * Check and write the form values. Returns the stored values before and after, for the caller that applies the change.
	 * @param array<string,mixed> $fields the typed values of the command, without `revision`
	 * @return array{0: array, 1: array}
	 * @throws DomainException when the page was changed since it was read
	 * @throws InvalidField for a value the page refuses
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields, string $activePrimary, AntiLockoutGuard $guard): array {
		$before = self::stored($document);
		if (!hash_equals(self::revision($before), $revision)) {
			throw new DomainException('The admin access settings changed. Refresh before saving.');
		}
		$after = self::checked($document, $before, $fields, $activePrimary, $guard);
		$writer = new class($document) {
			/** @var array<string,ConfigSection> */
			private array $sections = [];

			public function __construct(private readonly DOMDocument $document) {}

			public function section(?string $name): ConfigSection {
				return $this->sections[$name ?? ''] ??= $name === null ? ConfigSection::create($this->document, 'system')
					: ConfigSection::create($this->document, 'system', $name);
			}
		};
		foreach (self::FLAGS as $field => [$section, $element]) {
			if ($after[$field] === $before[$field]) continue;
			if ($field === 'enablesshd' || $field === 'sshdagentforwarding') {
				$after[$field] ? $writer->section($section)->set($element, 'enabled') : $writer->section($section)->remove($element);
			} else {
				$writer->section($section)->setFlag($element, $after[$field]);
			}
		}
		if ($after['ssl-certref'] !== $before['ssl-certref']) {
			$writer->section('webgui')->setOrRemove('ssl-certref', $after['ssl-certref']);
		}
		if ($after['althostnames'] !== $before['althostnames']) {
			$writer->section('webgui')->setOrRemove('althostnames', implode(' ', $after['althostnames']));
		}
		if ($after['sshport'] !== $before['sshport']) {
			$after['sshport'] === SshdSettings::DEFAULT_PORT ? $writer->section('ssh')->remove('port') : $writer->section('ssh')->set('port', (string)$after['sshport']);
		}
		if ($after['sshdkeyonly'] !== $before['sshdkeyonly']) {
			$after['sshdkeyonly'] === SshdSettings::PASSWORD_OR_KEY ? $writer->section('ssh')->remove('sshdkeyonly')
				: $writer->section('ssh')->set('sshdkeyonly', $after['sshdkeyonly']);
		}
		foreach (self::GUARD as $field => [$element, $default]) {
			if ($after[$field] === $before[$field]) continue;
			$after[$field] === $default ? $writer->section(null)->remove($element) : $writer->section(null)->set($element, (string)$after[$field]);
		}
		if ($after['sshguard_whitelist'] !== $before['sshguard_whitelist']) {
			$writer->section(null)->setOrRemove('sshguard_whitelist', implode(' ', $after['sshguard_whitelist']));
		}
		if ($after['serialspeed'] !== $before['serialspeed']) {
			$after['serialspeed'] === SerialConsoleSettings::SPEEDS[0] ? $writer->section(null)->remove('serialspeed') : $writer->section(null)->set('serialspeed', $after['serialspeed']);
		}
		if ($after['primaryconsole'] !== self::effective($before['primaryconsole'], $activePrimary)) {
			$writer->section(null)->set('primaryconsole', $after['primaryconsole']);
		} else {
			$after['primaryconsole'] = $before['primaryconsole'];
		}
		return [$before, $after];
	}

	private static function effective(string $stored, string $activePrimary): string {
		return $stored === '' ? $activePrimary : $stored;
	}

	private static function checked(DOMDocument $document, array $before, array $fields, string $activePrimary, AntiLockoutGuard $guard): array {
		$after = $before;
		foreach (self::FLAGS as $field => $unused) {
			if (array_key_exists($field, $fields)) $after[$field] = $fields[$field] === true;
		}
		$names = self::unique($fields['althostnames'] ?? $before['althostnames'], 'althostnames', self::MAX_NAMES, 'Alternate hostname');
		foreach ($names as $name) {
			if (!TextFormat::NetworkHost->accepts($name)) throw new InvalidField('althostnames', 'Alternate hostname ' . $name . ' is not a valid hostname or address.');
		}
		$after['althostnames'] = $names;
		$webPort = $fields['webguiport'] ?? $before['webguiport'];
		if (!is_int($webPort) || !PortRange::validPort($webPort)) throw new InvalidField('webguiport', 'A valid port number must be specified.');
		$after['webguiport'] = $webPort;
		$certificate = $fields['ssl-certref'] ?? $before['ssl-certref'];
		if (!is_string($certificate)) throw new InvalidField('ssl-certref', 'Choose a certificate.');
		if ($certificate !== '' && $certificate !== $before['ssl-certref']) {
			$problem = ServerChain::problem($document, $certificate, time());
			if ($problem !== null) throw new InvalidField('ssl-certref', $problem);
		}
		$after['ssl-certref'] = $certificate;
		$port = $fields['sshport'] ?? $before['sshport'];
		if (!is_int($port) || $port < 1 || $port > 65535) throw new InvalidField('sshport', 'A valid port number must be specified.');
		if ($port === $webPort) throw new InvalidField('sshport', 'The secure shell port must differ from the webConfigurator port.');
		$after['sshport'] = $port;
		$mode = $fields['sshdkeyonly'] ?? $before['sshdkeyonly'];
		if (!in_array($mode, SshdSettings::AUTHENTICATION, true)) throw new InvalidField('sshdkeyonly', 'Choose one of the listed authentication methods.');
		$after['sshdkeyonly'] = $mode;
		foreach ([['sshguard_threshold', 'Threshold'], ['sshguard_blocktime', 'Blocktime'], ['sshguard_detection_time', 'Detection time']] as [$field, $label]) {
			$value = $fields[$field] ?? $before[$field];
			if (!is_int($value) || $value < 1 || $value > SshGuardSettings::MAX_VALUE) {
				throw new InvalidField($field, 'Login Protection ' . $label . ' must be a positive whole number.');
			}
			$after[$field] = $value;
		}
		$list = self::unique($fields['sshguard_whitelist'] ?? $before['sshguard_whitelist'], 'sshguard_whitelist', SshGuardSettings::MAX_PASS_LIST, 'Pass list address');
		foreach ($list as $entry) {
			if (!TextFormat::IpHostOrNetwork->accepts($entry)) throw new InvalidField('sshguard_whitelist', "Invalid subnet '" . $entry . "' added to the Login Protection pass list.");
		}
		$after['sshguard_whitelist'] = $list;
		$speed = $fields['serialspeed'] ?? $before['serialspeed'];
		if (!in_array($speed, SerialConsoleSettings::SPEEDS, true)) throw new InvalidField('serialspeed', 'Choose one of the listed serial speeds.');
		$after['serialspeed'] = $speed;
		$primary = $fields['primaryconsole'] ?? self::effective($before['primaryconsole'], $activePrimary);
		if (!in_array($primary, SerialConsoleSettings::PRIMARY, true)) throw new InvalidField('primaryconsole', 'Choose the serial or the video console.');
		if ($primary === 'serial' && !$after['enableserial']) throw new InvalidField('primaryconsole', 'Enable the serial terminal before making the serial console primary.');
		$after['primaryconsole'] = $primary;
		if ($after['noantilockout'] && !$before['noantilockout'] && !$guard->permitsManagement($document)) {
			throw new InvalidField('noantilockout', 'Create and confirm a firewall rule that permits access to the webConfigurator before disabling the anti-lockout rule.');
		}
		return $after;
	}

	/** @return list<string> */
	private static function unique(mixed $values, string $field, int $max, string $label): array {
		if (!is_array($values) || !array_is_list($values) || count($values) > $max) throw new InvalidField($field, 'Enter at most ' . $max . ' entries.');
		$seen = [];
		foreach ($values as $value) {
			if (!is_string($value) || $value === '' || isset($seen[strtolower($value)])) throw new InvalidField($field, $label . ' entries must be unique and not empty.');
			$seen[strtolower($value)] = true;
		}
		return $values;
	}

	/** @return list<string> */
	private static function words(?string $text): array {
		return $text === null ? [] : array_values(array_filter(preg_split('/\s+/', trim($text)) ?: [], static fn(string $word): bool => $word !== ''));
	}

	private static function number(?string $text, int $default, int $max): int {
		return $text !== null && preg_match('/\A[1-9][0-9]{0,9}\z/', trim($text)) && (int)trim($text) <= $max ? (int)trim($text) : $default;
	}
}
