<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Notifications\Smtp\SmtpConnection;
use FreeSense\Notifications\Smtp\SmtpFailure;
use FreeSense\Notifications\Smtp\SmtpSecurity;
use FreeSense\Notifications\Smtp\SmtpTransport;

/**
 * An in-memory SMTP server that speaks the protocol (EHLO, STARTTLS, AUTH PLAIN and LOGIN, MAIL, RCPT, DATA, QUIT)
 * as transport and connection at once, and records everything the client sent. No socket is ever opened.
 * Options: starttls, auth (bool), requireTlsForAuth, user, password, tlsFails, rejectRecipient (code), refuse,
 * greeting, extraEhloLines (int), silent (stop answering).
 */
final class FakeSmtpServer implements SmtpTransport, SmtpConnection {
	/** @var list<string> reply lines waiting to be read */
	private array $outbox = [];
	private string $buffer = '';
	private bool $tls = false;
	private bool $inData = false;
	private ?string $loginStep = null;
	private string $loginUser = '';
	/** @var list<string> every command line received, in order (data lines excluded) */
	public array $commands = [];
	public array $opened = [];
	public int $upgrades = 0;
	public bool $closed = false;
	public ?array $mail = null;
	public string $data = '';
	public array $options;

	public function __construct(array $options = []) {
		$this->options = $options + ['starttls' => false, 'auth' => false, 'requireTlsForAuth' => false, 'user' => 'mailer', 'password' => 'S3cret-pass',
			'tlsFails' => false, 'rejectRecipient' => 0, 'refuse' => false, 'greeting' => '220 fake ESMTP ready', 'extraEhloLines' => 0, 'silent' => false];
	}

	public function open(string $host, int $port, SmtpSecurity $security, bool $verify, int $timeoutSeconds): SmtpConnection {
		$this->opened[] = compact('host', 'port', 'security', 'verify', 'timeoutSeconds');
		if ($this->options['refuse']) {
			throw new SmtpFailure('Could not connect to the mail server.', true);
		}
		$this->tls = $security === SmtpSecurity::Ssl;
		$this->data = '';
		$this->outbox = [$this->options['greeting']];
		return $this;
	}

	public function readLine(): string {
		if ($this->outbox === []) {
			throw new SmtpFailure('The mail server did not answer within 20 seconds.', true);
		}
		return array_shift($this->outbox);
	}

	public function write(string $data): void {
		$this->buffer .= $data;
		while (($end = strpos($this->buffer, "\r\n")) !== false) {
			$line = substr($this->buffer, 0, $end);
			$this->buffer = substr($this->buffer, $end + 2);
			$this->line($line);
		}
	}

	public function upgrade(): void {
		if ($this->options['tlsFails']) {
			throw new SmtpFailure('TLS could not be started with the mail server.');
		}
		$this->upgrades++;
		$this->tls = true;
	}

	public function close(): void {
		$this->closed = true;
	}

	public function encrypted(): bool {
		return $this->tls;
	}

	private function say(string ...$lines): void {
		if (!$this->options['silent']) {
			array_push($this->outbox, ...$lines);
		}
	}

	private function line(string $line): void {
		if ($this->inData) {
			if ($line === '.') {
				$this->inData = false;
				$this->say('250 2.0.0 queued as FAKE1');
			} else {
				$this->data .= $line . "\r\n";
			}
			return;
		}
		if ($this->loginStep !== null) {
			$this->login($line);
			return;
		}
		$this->commands[] = $line;
		$word = strtoupper(strtok($line, ' ') ?: '');
		switch ($word) {
			case 'EHLO':
				$lines = ['250-fake.test', '250-SIZE 10240000'];
				for ($i = 0; $i < $this->options['extraEhloLines']; $i++) $lines[] = '250-X-PAD' . $i;
				if ($this->options['starttls'] && !$this->tls) $lines[] = '250-STARTTLS';
				if ($this->options['auth'] && ($this->tls || !$this->options['requireTlsForAuth'])) $lines[] = '250-AUTH PLAIN LOGIN';
				$lines[] = '250 8BITMIME';
				$this->say(...$lines);
				break;
			case 'STARTTLS':
				$this->say('220 2.0.0 Ready to start TLS');
				break;
			case 'AUTH':
				$this->auth($line);
				break;
			case 'MAIL':
				$this->mail = ['from' => $this->address($line), 'to' => null];
				$this->say('250 2.1.0 Ok');
				break;
			case 'RCPT':
				if ($this->options['rejectRecipient'] > 0) {
					$this->say($this->options['rejectRecipient'] . ' 5.1.1 User unknown');
					break;
				}
				$this->mail['to'] = $this->address($line);
				$this->say('250 2.1.5 Ok');
				break;
			case 'DATA':
				$this->inData = true;
				$this->say('354 End data with <CR><LF>.<CR><LF>');
				break;
			case 'QUIT':
				$this->say('221 Bye');
				break;
			default:
				$this->say('500 5.5.2 Error: command not recognized');
		}
	}

	private function address(string $line): string {
		return preg_match('/<([^>]*)>/', $line, $match) === 1 ? $match[1] : '';
	}

	private function auth(string $line): void {
		$parts = explode(' ', $line);
		if (strtoupper($parts[1] ?? '') === 'PLAIN') {
			$decoded = base64_decode($parts[2] ?? '', true);
			$this->say($decoded === "\0" . $this->options['user'] . "\0" . $this->options['password'] ? '235 2.7.0 Authentication successful'
				: '535 5.7.8 Authentication credentials invalid');
			return;
		}
		if (strtoupper($parts[1] ?? '') === 'LOGIN') {
			$this->loginStep = 'user';
			$this->say('334 VXNlcm5hbWU6');
			return;
		}
		$this->say('504 5.5.4 Unrecognized authentication type');
	}

	private function login(string $line): void {
		if ($this->loginStep === 'user') {
			$this->loginUser = (string)base64_decode($line, true);
			$this->loginStep = 'pass';
			$this->say('334 UGFzc3dvcmQ6');
			return;
		}
		$this->loginStep = null;
		$this->say($this->loginUser === $this->options['user'] && base64_decode($line, true) === $this->options['password']
			? '235 2.7.0 Authentication successful' : '535 5.7.8 Authentication credentials invalid');
	}
}
