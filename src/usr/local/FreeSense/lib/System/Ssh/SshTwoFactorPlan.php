<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use DOMDocument;
use FreeSense\Auth\TwoFactor\TwoFactorAccounts;
use FreeSense\Auth\TwoFactor\TwoFactorSettings;
use FreeSense\System\Admin\AdminAccessConfig;

/**
 * The files that make SSH password logins of enrolled users ask for the authenticator code, through
 * pam_google_authenticator (security/pam_google_authenticator). Pure text; SshTwoFactorService writes it.
 *
 * Only enrolled users and users who must enrol are named in `Match User`; everybody else keeps the settings of
 * Admin Access untouched. Enrolled users sign in through their own PAM service, which runs the code module (never
 * `nullok`: a missing secret file refuses) and then the ordinary `sshd` stack, so the Local Database, RADIUS and LDAP
 * shell sign-in keep working. A user who must enrol has no SSH password sign-in until enrolled; the same holds for
 * enrolled users while the module is not installed. Public keys keep working unless the key setting asks for a code.
 * `root` shares the password and the second factor of the UID 0 administrator.
 */
final readonly class SshTwoFactorPlan {
	public const string MATCH_FILE = SshdConfig::TWO_FACTOR_FILE;
	public const string SECRETS = '/etc/ssh/totp';
	public const string PAM_DIRECTORY = '/usr/local/etc/pam.d';
	/** Code, then password. */
	public const string SERVICE_FULL = 'freesense-sshd-2fa';
	/** Code only, after a public key. */
	public const string SERVICE_CODE = 'freesense-sshd-code';
	public const string MODULE = '/usr/local/lib/pam_google_authenticator.so';
	private const string HEADER = "# Managed by FreeSense (System > User Manager > Two-Factor). Changes made here are overwritten.\n";
	/** The account name rule (TextFormat::AccountName); `.` and `..` cannot name a secret file. */
	private const string NAME = '/\A(?!\.\.?\z)[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\z/';

	/**
	 * @param array<string,string> $secrets sign-in name => base32 secret of every enrolled user
	 * @param list<string> $blocked sign-in names that get no SSH password sign-in
	 * @param list<string> $superusers those of both lists that are UID 0
	 * @param list<string> $unprotected enrolled or required accounts whose name these files cannot express
	 */
	private function __construct(public SshdSettings $sshd, public array $secrets, public array $blocked, public TwoFactorSettings $settings,
		private array $superusers = [], public array $unprotected = []) {}

	/** Whether SSH can be told about this account. A second factor is refused for a name it cannot express. */
	public static function expressible(string $name): bool {
		return preg_match(self::NAME, $name) === 1;
	}

	public static function fromDocument(DOMDocument $document, bool $moduleInstalled): self {
		$accounts = new TwoFactorAccounts($document);
		$xpath = new \DOMXPath($document);
		$secrets = [];
		$blocked = [];
		$superusers = [];
		$unprotected = [];
		foreach ($accounts->users() as $user) {
			$enrolled = $accounts->enrolled($user);
			if (!$enrolled && !$accounts->required($user)) continue;
			if (!self::expressible($user)) {
				$unprotected[] = $user;
				continue;
			}
			$names = [$user];
			$uid = $xpath->evaluate('string(/freesense/system/user[name=' . \DOMXPath::quote($user) . ']/uid)');
			if ($uid === '0') {
				if ($user !== 'root') $names[] = 'root';
				array_push($superusers, ...$names);
			}
			$secret = $enrolled && $moduleInstalled ? $accounts->secret($user) : null;
			foreach ($names as $name) {
				if ($secret !== null) $secrets[$name] = $secret;
				else $blocked[] = $name;
			}
		}
		ksort($secrets, SORT_STRING);
		sort($blocked, SORT_STRING);
		return new self(AdminAccessConfig::sshd(AdminAccessConfig::stored($document)), $secrets, $blocked,
			TwoFactorSettings::fromDocument($document), $superusers, $unprotected);
	}

	/** Whether any account needs the SSH files at all. */
	public function needed(): bool {
		return $this->secrets !== [] || $this->blocked !== [];
	}

	/** The `Match User` blocks included by the FreeSense sshd configuration, or null when none are needed. */
	public function match(): ?string {
		$keyOnly = $this->sshd->authentication === SshdSettings::KEY_ONLY;
		$both = $this->sshd->authentication === SshdSettings::BOTH;
		$afterKey = $this->settings->sshAfterKey;
		$blocks = [];
		// With keys only there is no password to protect: the code is asked only when the key setting says so.
		if ($this->secrets !== [] && (!$keyOnly || $afterKey)) {
			$methods = match (true) {
				$keyOnly, $both => 'publickey,keyboard-interactive:pam',
				$afterKey => 'publickey,keyboard-interactive:pam keyboard-interactive:pam',
				default => 'publickey keyboard-interactive:pam',
			};
			$block = ['Match User ' . implode(',', array_keys($this->secrets)),
				'PAMServiceName ' . ($keyOnly ? self::SERVICE_CODE : self::SERVICE_FULL),
				'PasswordAuthentication no', 'KbdInteractiveAuthentication yes', 'AuthenticationMethods ' . $methods];
			// Keys only renders `PermitRootLogin prohibit-password`, under which sshd refuses a UID 0 login that ends with the
			// code. AuthenticationMethods still demands the key first, so permitting it here opens no password sign-in.
			if ($keyOnly && array_intersect(array_map(strval(...), array_keys($this->secrets)), $this->superusers) !== []) {
				$block[] = 'PermitRootLogin yes';
			}
			$blocks[] = $block;
		}
		$refused = $this->blocked;
		// A key cannot be followed by a code that does not exist yet.
		if ($refused !== [] && !($keyOnly && !$afterKey)) {
			$block = ['Match User ' . implode(',', $refused), 'PasswordAuthentication no', 'KbdInteractiveAuthentication no'];
			if (!$both) $block[] = 'AuthenticationMethods publickey';
			$blocks[] = $block;
		}
		return self::blocks($blocks);
	}

	/**
	 * What is written when sshd refuses match(), in directives every sshd knows, naming only accounts with a second
	 * factor. With "Code after SSH key" a key must not sign them in without the code, so they get no SSH login at all
	 * (the console is the way back in). Otherwise only the password is switched off and keys work as configured; with
	 * keys only there is then nothing to switch off.
	 */
	public function closed(): ?string {
		$names = [...array_map(strval(...), array_keys($this->secrets)), ...$this->blocked];
		if ($names === []) return null;
		$match = 'Match User ' . implode(',', $names);
		if ($this->settings->sshAfterKey) return self::blocks([[$match, 'DenyUsers ' . implode(' ', $names)]]);
		if ($this->sshd->authentication === SshdSettings::KEY_ONLY) return null;
		$block = [$match, 'PasswordAuthentication no', 'KbdInteractiveAuthentication no'];
		if ($this->sshd->authentication !== SshdSettings::BOTH) $block[] = 'AuthenticationMethods publickey';
		return self::blocks([$block]);
	}

	/** @param list<list<string>> $blocks */
	private static function blocks(array $blocks): ?string {
		if ($blocks === []) return null;
		return self::HEADER . implode('', array_map(static fn(array $lines): string => $lines[0] . "\n\t" . implode("\n\t", array_slice($lines, 1)) . "\n", $blocks));
	}

	/** @return array<string,string> PAM service file => content */
	public function pam(): array {
		$module = 'auth		required	' . self::MODULE . '	secret=' . self::SECRETS . '/${USER} user=root';
		$rest = "account		include		sshd\nsession		include		sshd\npassword	include		sshd\n";
		return [
			self::PAM_DIRECTORY . '/' . self::SERVICE_FULL => self::HEADER . $module . "\nauth		include		sshd\n" . $rest,
			self::PAM_DIRECTORY . '/' . self::SERVICE_CODE => self::HEADER . $module . "\n" . $rest,
		];
	}

	/**
	 * The secret file of pam_google_authenticator: SHA-1 TOTP, each code once, at most three attempts in 30 seconds.
	 * The module counts the whole window, so one step of clock difference each side is 3.
	 */
	public function secretFile(string $secret): string {
		return $secret . "\n\" RATE_LIMIT 3 30\n\" WINDOW_SIZE " . ($this->settings->window * 2 + 1) . "\n\" DISALLOW_REUSE\n\" TOTP_AUTH\n";
	}
}
