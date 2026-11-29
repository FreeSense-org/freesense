<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * The `remotebackup` section with the pinned 1.2 element names: schedule settings and `backuptarget` records. Flags are
 * present-or-absent elements. Secrets stay in the configuration and are never part of a view.
 */
final class RemoteBackupSettings {
	public const int DEFAULT_RETENTION = 30;
	public const int MAX_RETENTION = 1000;
	public const int MIN_PASSPHRASE = 12;
	public const int MAX_TARGETS = 16;
	public const array TYPES = ['s3', 'webdav', 'sftp'];
	public const array FREQUENCIES = ['none', 'hourly', 'daily', 'weekly'];
	public const array FLAGS = ['enable', 'onchange', 'notify_success'];
	public const array TARGET_FLAGS = ['enable', 'include_sshkeys', 'include_extra', 's3_path_style'];
	/** The text fields of each storage type. */
	public const array FIELDS = [
		's3' => ['s3_endpoint', 's3_region', 's3_bucket', 's3_prefix', 's3_access_key', 's3_secret_key'],
		'webdav' => ['dav_url', 'dav_username', 'dav_password'],
		'sftp' => ['sftp_host', 'sftp_port', 'sftp_username', 'sftp_path', 'sftp_hostkey'],
	];
	/** Written once, kept when the field is left empty, never shown. */
	public const array SECRETS = ['s3_secret_key', 'dav_password'];

	/** @return array{enable:bool,passphrase:string,frequency:string,minute:int,hour:int,weekday:int,onchange:bool,notify_success:bool} */
	public static function read(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		$text = static fn(string $name): string => (string)$path->evaluate("string(/freesense/remotebackup/$name)");
		$number = static fn(string $name, int $default, int $max): int => ctype_digit($text($name)) && (int)$text($name) <= $max ? (int)$text($name) : $default;
		$values = ['passphrase' => $text('passphrase'),
			'frequency' => in_array($text('frequency'), self::FREQUENCIES, true) ? $text('frequency') : 'daily',
			'minute' => $number('minute', 17, 59), 'hour' => $number('hour', 2, 23), 'weekday' => $number('weekday', 0, 6)];
		foreach (self::FLAGS as $flag) {
			$values[$flag] = $path->query("/freesense/remotebackup/$flag")->length > 0;
		}
		return $values;
	}

	/** @return list<array<string,mixed>> every target with all its fields, secrets included: never send to a client */
	public static function targets(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		$targets = [];
		foreach ($path->query('/freesense/remotebackup/backuptarget') as $element) {
			$text = static fn(string $name): string => (string)$path->evaluate("string(./$name)", $element);
			$id = $text('id');
			if (preg_match('/\A[A-Za-z0-9]{1,32}\z/D', $id) !== 1) {
				continue;
			}
			$retention = $text('retention');
			$target = ['id' => $id, 'type' => $text('type'), 'descr' => $text('descr'),
				'retention' => ctype_digit($retention) && (int)$retention >= 1 ? min((int)$retention, self::MAX_RETENTION) : self::DEFAULT_RETENTION,
				'sftp_privkey' => $text('sftp_privkey'), 'sftp_pubkey' => $text('sftp_pubkey')];
			foreach (self::TARGET_FLAGS as $flag) {
				$target[$flag] = $path->query("./$flag", $element)->length > 0;
			}
			foreach (array_merge(...array_values(self::FIELDS)) as $field) {
				$target[$field] = $text($field);
			}
			$targets[] = $target;
		}
		return $targets;
	}

	/** @return array<string,mixed> */
	public static function target(DOMDocument $doc, string $id): array {
		return array_find(self::targets($doc), static fn(array $target): bool => $target['id'] === $id)
			?? throw new InvalidField('id', 'The backup target no longer exists.');
	}

	/** @param array<string,mixed> $values the form; an empty passphrase keeps the stored one */
	public static function save(DOMDocument $doc, array $values): void {
		$current = self::read($doc);
		$passphrase = (string)$values['passphrase'];
		if ($passphrase !== '') {
			if ($passphrase !== (string)$values['passphrase_confirm']) {
				throw new InvalidField('passphrase_confirm', 'The passphrase and its confirmation do not match.');
			}
			if (strlen($passphrase) < self::MIN_PASSPHRASE) {
				throw new InvalidField('passphrase', 'The passphrase must be at least 12 characters long.');
			}
			if (preg_match('/[\x00-\x1f\x7f]/', $passphrase) === 1) {
				throw new InvalidField('passphrase', 'Control characters are not allowed.');
			}
		} elseif ($values['enable'] && $current['passphrase'] === '') {
			throw new InvalidField('passphrase', 'An encryption passphrase is required to enable remote backups.');
		}
		$section = self::section($doc);
		foreach (self::FLAGS as $flag) {
			self::put($section, $flag, $values[$flag] ? '' : null);
		}
		if ($passphrase !== '') {
			self::put($section, 'passphrase', $passphrase);
		}
		self::put($section, 'frequency', $values['frequency']);
		foreach (['minute', 'hour', 'weekday'] as $number) {
			self::put($section, $number, (string)$values[$number]);
		}
	}

	/**
	 * Add (empty id) or change a target. An empty secret keeps the stored one.
	 * @param array<string,mixed> $values
	 * @param \Closure(): array{private:string,public:string} $keypair a new SFTP key pair
	 * @return string the id
	 */
	public static function saveTarget(DOMDocument $doc, array $values, \Closure $keypair): string {
		$existing = $values['id'] === '' ? null : self::target($doc, $values['id']);
		if ($existing === null && count(self::targets($doc)) >= self::MAX_TARGETS) {
			throw new InvalidField('type', 'No more backup targets can be added.');
		}
		$type = $values['type'];
		$target = ['id' => $existing['id'] ?? bin2hex(random_bytes(6)), 'type' => $type, 'descr' => trim((string)$values['descr']),
			'retention' => (string)($values['retention'] === '' ? self::DEFAULT_RETENTION : $values['retention'])];
		if (!ctype_digit($target['retention']) || (int)$target['retention'] < 1 || (int)$target['retention'] > self::MAX_RETENTION) {
			throw new InvalidField('retention', 'Retention must be between 1 and 1000 backups.');
		}
		foreach (self::FIELDS[$type] as $field) {
			$value = (string)$values[$field];
			if (in_array($field, self::SECRETS, true)) {
				$value = $value === '' && $existing !== null && $existing['type'] === $type ? $existing[$field] : $value;
				// A stored secret is never sent to a server the operator did not enter it for.
				if ((string)$values[$field] === '' && $value !== '' && self::server($type, $values) !== self::server($type, $existing)) {
					throw new InvalidField($field, 'Enter the secret again: the server address changed.');
				}
			} else {
				$value = trim($value);
			}
			if (($error = self::error($field, $value)) !== null) {
				throw new InvalidField($field, $error);
			}
			$target[$field] = $value;
		}
		if ($type === 'sftp') {
			$pair = $existing !== null && $existing['sftp_privkey'] !== '' ? null : $keypair();
			$target['sftp_privkey'] = $pair === null ? $existing['sftp_privkey'] : base64_encode($pair['private']);
			$target['sftp_pubkey'] = $pair === null ? $existing['sftp_pubkey'] : $pair['public'];
		}
		$section = self::section($doc);
		$element = $existing === null ? $section->appendChild($doc->createElement('backuptarget')) : self::element($doc, $existing['id']);
		while ($element->firstChild !== null) {
			$element->removeChild($element->firstChild);
		}
		foreach ($target as $name => $value) {
			self::put($element, $name, (string)$value);
		}
		foreach (['enable', 'include_sshkeys', 'include_extra', ...($type === 's3' ? ['s3_path_style'] : [])] as $flag) {
			if ($values[$flag]) {
				self::put($element, $flag, '');
			}
		}
		return $target['id'];
	}

	public static function delete(DOMDocument $doc, string $id): void {
		self::element($doc, $id)->remove();
	}

	public static function toggle(DOMDocument $doc, string $id): bool {
		$enabled = self::target($doc, $id)['enable'];
		self::put(self::element($doc, $id), 'enable', $enabled ? null : '');
		return !$enabled;
	}

	/** Why a target field cannot be used, or null. */
	public static function error(string $field, string $value): ?string {
		if (preg_match('/[\x00-\x1f\x7f]/', $value) === 1 || strlen($value) > 2048) {
			return 'The value is too long or has control characters.';
		}
		$matches = static fn(string $pattern, string $message): ?string => preg_match($pattern, $value) === 1 ? null : $message;
		return match ($field) {
			's3_endpoint' => self::url($value) ? null : 'The S3 endpoint must be an http:// or https:// URL.',
			's3_bucket' => $matches('/\A[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\z/D', 'The bucket name is invalid.'),
			's3_region' => $matches('/\A[A-Za-z0-9-]{1,32}\z/D', 'The region is invalid (use "auto" for Cloudflare R2).'),
			's3_prefix' => $value === '' || (preg_match('#\A[A-Za-z0-9._/-]{1,200}\z#D', $value) === 1 && !str_contains($value, '..'))
				? null : 'The prefix may contain letters, digits, ".", "_", "-" and "/" only.',
			's3_access_key' => $matches('/\A[\x21-\x7e]{1,128}\z/D', 'The access key ID is required.'),
			's3_secret_key' => $matches('/\A[\x21-\x7e]{1,256}\z/D', 'The secret access key is required.'),
			'dav_url' => self::url($value) ? null : 'The WebDAV URL must be an http:// or https:// URL.',
			'dav_username' => str_contains($value, ':') ? 'The WebDAV username contains invalid characters.' : null,
			'dav_password' => null,
			'sftp_host' => filter_var($value, FILTER_VALIDATE_IP) !== false
				|| preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\z/D', $value) === 1 ? null : 'The SFTP host must be a hostname or IP address.',
			'sftp_port' => ctype_digit($value) && (int)$value >= 1 && (int)$value <= 65535 ? null : 'The SFTP port is invalid.',
			'sftp_username' => $matches('/\A[A-Za-z0-9._][A-Za-z0-9._-]{0,63}\z/D', 'The SFTP username is invalid.'),
			'sftp_path' => strpbrk($value, "\"\\") === false && strlen($value) <= 255 ? null : 'The remote directory may not contain quotes, backslashes or control characters.',
			'sftp_hostkey' => $value === '' || SftpStorage::fingerprint($value) !== null ? null : 'The trusted host key is not a valid SSH public key.',
		};
	}

	/** An http(s) URL without credentials, query or fragment. */
	private static function url(string $url): bool {
		$parts = parse_url($url);
		return is_array($parts) && in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true) && ($parts['host'] ?? '') !== ''
			&& !isset($parts['user']) && !isset($parts['pass']) && !isset($parts['query']) && !isset($parts['fragment']);
	}

	private static function server(string $type, array $fields): string {
		return trim((string)($fields[$type === 's3' ? 's3_endpoint' : 'dav_url'] ?? ''));
	}

	private static function section(DOMDocument $doc): DOMElement {
		$found = (new DOMXPath($doc))->query('/freesense/remotebackup')->item(0);
		return $found instanceof DOMElement ? $found : $doc->documentElement->appendChild($doc->createElement('remotebackup'));
	}

	private static function element(DOMDocument $doc, string $id): DOMElement {
		foreach ((new DOMXPath($doc))->query('/freesense/remotebackup/backuptarget') as $element) {
			if ((new DOMXPath($doc))->evaluate('string(./id)', $element) === $id) {
				return $element;
			}
		}
		throw new InvalidField('id', 'The backup target no longer exists.');
	}

	private static function put(DOMElement $parent, string $name, ?string $value): void {
		$found = (new DOMXPath($parent->ownerDocument))->query('./' . $name, $parent)->item(0);
		if ($value === null) {
			$found?->parentNode->removeChild($found);
			return;
		}
		$found ??= $parent->appendChild($parent->ownerDocument->createElement($name));
		$found->textContent = $value;
	}
}
