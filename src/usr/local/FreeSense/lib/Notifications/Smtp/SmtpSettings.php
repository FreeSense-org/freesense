<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

use FreeSense\Notifications\ConfigSection;
use DOMDocument;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * Mail settings (`notifications/smtp`). The element names and meanings are those of the pinned release: `disable`, `ssl`
 * (TLS from the first byte) and `sslvalidate` are unchanged. `starttls` is the one added flag. The password is stored as
 * before and only the SMTP client ever receives it.
 */
final readonly class SmtpSettings {
	public const int DEFAULT_TIMEOUT = 20;
	public const int MAX_TIMEOUT = 300;
	public const array MECHANISMS = ['PLAIN', 'LOGIN'];

	public function __construct(public bool $disabled, public string $host, public ?int $port, public ?int $timeout,
		public SmtpSecurity $security, public bool $validate, public string $from, public string $notify,
		public string $username, public string $password, public string $mechanism) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'notifications', 'smtp');
		$number = static fn(?string $text, int $max): ?int
			=> $text !== null && preg_match('/\A[1-9][0-9]{0,5}\z/', trim($text)) === 1 && (int)$text <= $max ? (int)$text : null;
		$mechanism = strtoupper(trim($section->text('authentication_mechanism') ?? ''));
		return new self($section->flag('disable'), trim($section->text('ipaddress') ?? ''), $number($section->text('port'), 65535),
			$number($section->text('timeout'), self::MAX_TIMEOUT),
			$section->flag('ssl') ? SmtpSecurity::Ssl : ($section->flag('starttls') ? SmtpSecurity::Starttls : SmtpSecurity::None),
			$section->text('sslvalidate') !== 'disabled', trim($section->text('fromaddress') ?? ''), trim($section->text('notifyemailaddress') ?? ''),
			$section->text('username') ?? '', $section->text('password') ?? '', in_array($mechanism, self::MECHANISMS, true) ? $mechanism : 'PLAIN');
	}

	/** Validate a submitted save. A missing password keeps the stored one. */
	public static function fromFields(array $values, self $current): self {
		$host = trim($values['smtpipaddress']);
		if ($host !== '' && !TextFormat::NetworkHost->accepts($host)) {
			throw new InvalidField('smtpipaddress', 'Please enter valid E-Mail server address.');
		}
		$security = SmtpSecurity::from($values['smtpsecurity']);
		$notify = trim($values['smtpnotifyemailaddress']);
		$from = trim($values['smtpfromaddress']);
		if ($from !== '' && !SmtpAddress::valid($from)) {
			throw new InvalidField('smtpfromaddress', 'Please enter a valid From e-mail address.');
		}
		if ($notify !== '' && !SmtpAddress::valid($notify)) {
			throw new InvalidField('smtpnotifyemailaddress', 'Please enter valid notification E-Mail address.');
		}
		$disabled = $values['disable_smtp'];
		if (!$disabled && $host !== '' && $notify === '') {
			throw new InvalidField('smtpnotifyemailaddress', 'Please enter valid notification E-Mail address.');
		}
		$username = $values['smtpusername'];
		$password = array_key_exists('smtppassword', $values) ? $values['smtppassword'] : $current->password;
		if (preg_match('/[\x00-\x1f\x7f]/', $password) === 1) {
			throw new InvalidField('smtppassword', 'The password cannot contain control characters.');
		}
		if ($username !== '' && $password !== '' && $host !== '' && !$security->encrypted() && !self::loopback($host)) {
			throw new InvalidField('smtpsecurity', 'Choose STARTTLS or SSL/TLS before a password is sent, or clear the credentials.');
		}
		return new self($disabled, $host, $values['smtpport'], $values['smtptimeout'], $security, $values['sslvalidate'], $from, $notify,
			$username, $password, $values['smtpauthmech']);
	}

	public static function loopback(string $host): bool {
		$host = strtolower(trim($host, '[]'));
		return $host === 'localhost' || $host === '::1' || preg_match('/\A127(?:\.[0-9]{1,3}){3}\z/', $host) === 1;
	}

	public function effectivePort(): int {
		return $this->port ?? $this->security->defaultPort();
	}

	public function effectiveTimeout(): int {
		return $this->timeout ?? self::DEFAULT_TIMEOUT;
	}

	public function hasCredentials(): bool {
		return $this->username !== '' && $this->password !== '';
	}

	/** A test or a delivery can start: a server and a recipient are set. */
	public function usable(): bool {
		return $this->host !== '' && $this->notify !== '';
	}

	public function write(DOMDocument $document): void {
		$section = ConfigSection::create($document, 'notifications', 'smtp');
		$section->setFlag('disable', $this->disabled);
		$section->setOrRemove('ipaddress', $this->host);
		$section->setOrRemove('port', $this->port === null ? '' : (string)$this->port);
		$section->setOrRemove('timeout', $this->timeout === null ? '' : (string)$this->timeout);
		$section->setFlag('ssl', $this->security === SmtpSecurity::Ssl);
		$section->setFlag('starttls', $this->security === SmtpSecurity::Starttls);
		$section->set('sslvalidate', $this->validate ? 'enabled' : 'disabled');
		$section->setOrRemove('fromaddress', $this->from);
		$section->setOrRemove('notifyemailaddress', $this->notify);
		$section->setOrRemove('username', $this->username);
		$section->setOrRemove('password', $this->password);
		$section->set('authentication_mechanism', $this->mechanism);
	}

	/** The saved values for the page. Port and timeout show what would be used; the password is only reported as set. */
	public function view(): array {
		return ['disable_smtp' => $this->disabled, 'smtpipaddress' => $this->host, 'smtpport' => $this->effectivePort(),
			'smtptimeout' => $this->effectiveTimeout(), 'smtpsecurity' => $this->security->value, 'sslvalidate' => $this->validate,
			'smtpfromaddress' => $this->from, 'smtpnotifyemailaddress' => $this->notify, 'smtpusername' => $this->username,
			'smtppasswordSet' => $this->password !== '', 'smtpauthmech' => $this->mechanism];
	}
}
