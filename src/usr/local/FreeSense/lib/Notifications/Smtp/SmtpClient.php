<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

use FreeSense\Notifications\Redactor;
use Closure;
use InvalidArgumentException;
use LogicException;

/**
 * A minimal SMTP submission client: EHLO, optional STARTTLS, AUTH PLAIN or LOGIN, one message, QUIT. It never falls back
 * from a requested TLS mode, never sends a password over an unencrypted link (except to this machine), bounds every
 * wait and reply, and keeps credentials out of every message it raises.
 */
final readonly class SmtpClient {
	private const int MAX_REPLY_LINES = 64;
	private const int MAX_DATA_BYTES = 262144;

	/** @param Closure():float $clock seconds, used for the overall deadline */
	public function __construct(private SmtpTransport $transport, private string $localName = 'localhost', private ?Closure $clock = null) {
		if (preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\z/D', $localName) !== 1) {
			throw new InvalidArgumentException('Invalid local host name for EHLO.');
		}
	}

	/** @throws SmtpFailure */
	public function send(SmtpSettings $settings, SmtpMessage $message): void {
		$redactor = new Redactor($settings->password, $settings->username);
		if ($settings->hasCredentials() && !$settings->security->encrypted() && !SmtpSettings::loopback($settings->host)) {
			throw new SmtpFailure('The password is not sent over an unencrypted connection. Choose STARTTLS or SSL/TLS.');
		}
		$now = $this->clock ?? static fn(): float => microtime(true);
		$timeout = $settings->effectiveTimeout();
		$deadline = $now() + min(120, $timeout * 3);
		$connection = $this->transport->open($settings->host, $settings->effectivePort(), $settings->security, $settings->validate, $timeout);
		try {
			$step = function (string $command, array $accept, string $what, ?string $secretCommand = null) use ($connection, $redactor, $now, $deadline): array {
				if ($now() > $deadline) {
					throw new SmtpFailure('The mail server took too long to answer.', true);
				}
				if ($command !== '') {
					$this->write($connection, $secretCommand ?? $command);
				}
				[$code, $lines] = $this->reply($connection);
				if (!in_array($code, $accept, true)) {
					$detail = $redactor->clean($lines[0] ?? '', 100);
					throw new SmtpFailure("The mail server did not accept $what ($code" . ($detail === '' ? '' : " $detail") . ').', $code >= 400 && $code < 500);
				}
				return $lines;
			};
			$step('', [220], 'the connection');
			$capabilities = $this->capabilities($step('EHLO ' . $this->localName, [250], 'the greeting'));
			if ($settings->security === SmtpSecurity::Starttls) {
				if (!isset($capabilities['STARTTLS'])) {
					throw new SmtpFailure('The mail server does not offer STARTTLS, so nothing was sent. Choose another connection security or fix the server.');
				}
				$step('STARTTLS', [220], 'STARTTLS');
				$connection->upgrade();
				$capabilities = $this->capabilities($step('EHLO ' . $this->localName, [250], 'the greeting after STARTTLS'));
			}
			if ($settings->hasCredentials()) {
				$this->authenticate($settings, $capabilities, $step);
			}
			$step('MAIL FROM:<' . $message->from . '>', [250], 'the sender address');
			$step('RCPT TO:<' . $message->to . '>', [250, 251], 'the recipient address');
			$step('DATA', [354], 'the message');
			$data = $message->render();
			if (strlen($data) > self::MAX_DATA_BYTES) {
				throw new SmtpFailure('The message is too large to send.');
			}
			$this->write($connection, $this->stuff($data) . "\r\n.\r\n", true);
			$step('', [250], 'the message');
			$this->quit($connection);
		} finally {
			$connection->close();
		}
	}

	private function authenticate(SmtpSettings $settings, array $capabilities, Closure $step): void {
		$mechanism = $settings->mechanism;
		if (!in_array($mechanism, $capabilities['AUTH'] ?? [], true)) {
			throw new SmtpFailure("The mail server does not offer $mechanism authentication.");
		}
		$bad = 'the user name and password';
		if ($mechanism === 'PLAIN') {
			$step('AUTH PLAIN', [235], $bad, 'AUTH PLAIN ' . base64_encode("\0" . $settings->username . "\0" . $settings->password));
			return;
		}
		$step('AUTH LOGIN', [334], 'the login');
		$step('x', [334], $bad, base64_encode($settings->username));
		$step('x', [235], $bad, base64_encode($settings->password));
	}

	/** @return array<string,list<string>|true> keyword => parameters */
	private function capabilities(array $lines): array {
		$result = [];
		foreach (array_slice($lines, 1) as $line) {
			$words = preg_split('/[ =]+/', strtoupper(trim($line)), -1, PREG_SPLIT_NO_EMPTY) ?: [];
			if ($words === []) continue;
			$keyword = array_shift($words);
			$result[$keyword] = $keyword === 'AUTH' ? array_merge($result['AUTH'] ?? [], $words) : true;
		}
		return $result;
	}

	/** @return array{int,list<string>} */
	private function reply(SmtpConnection $connection): array {
		$lines = [];
		$code = null;
		for ($i = 0; $i < self::MAX_REPLY_LINES; $i++) {
			$line = $connection->readLine();
			if (preg_match('/\A([2-5][0-9]{2})([ -]|\z)(.*)\z/s', $line, $match) !== 1 || ($code !== null && $code !== (int)$match[1])) {
				throw new SmtpFailure('The mail server sent a reply that is not SMTP.', true);
			}
			$code = (int)$match[1];
			$lines[] = $match[3];
			if ($match[2] !== '-') {
				return [$code, $lines];
			}
		}
		throw new SmtpFailure('The mail server sent too long a reply.', true);
	}

	private function write(SmtpConnection $connection, string $text, bool $data = false): void {
		if (!$data && preg_match('/[\x00\r\n]/', $text) === 1) {
			throw new LogicException('A command line cannot hold control characters.');
		}
		$connection->write($data ? $text : $text . "\r\n");
	}

	/** Double a leading dot on every line so the message cannot end the data early. */
	private function stuff(string $data): string {
		return (string)preg_replace('/^\./m', '..', $data);
	}

	private function quit(SmtpConnection $connection): void {
		try {
			$connection->write("QUIT\r\n");
		} catch (SmtpFailure) {
			// The message was accepted; a failure while saying goodbye changes nothing.
		}
	}
}
