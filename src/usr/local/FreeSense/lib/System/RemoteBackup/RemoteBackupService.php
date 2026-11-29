<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

use Closure;
use DOMDocument;
use FreeSense\Config\Backup\BackupBuilder;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Severity;
use RuntimeException;
use Throwable;

/**
 * Encrypted configuration backups to remote storage (pinned remote_backup.inc). Every file is the encrypted download of
 * Diagnostics > Backup & Restore with a `.sha256` manifest beside it, which detects corruption but not tampering.
 */
final readonly class RemoteBackupService {
	public const string STATE_DIRECTORY = '/var/db/freesense-remote-backup';

	/** @param ?Closure(array<string,mixed>): RemoteStorage $storage @param ?Closure(Severity,string): void $notify */
	public function __construct(private ConfigurationStore $store, private string $state = self::STATE_DIRECTORY, private ?Closure $storage = null,
		private ?Closure $notify = null, private BackupBuilder $builder = new BackupBuilder(), private ?int $iterations = null) {}

	public static function standard(ConfigurationStore $store): self {
		return new self($store, getenv('FREESENSE_REMOTE_BACKUP_DIR') ?: self::STATE_DIRECTORY);
	}

	/** @param array<string,mixed> $target */
	public function storage(array $target): RemoteStorage {
		if ($this->storage !== null) {
			return ($this->storage)($target);
		}
		return match ($target['type']) {
			's3' => new S3Storage($target),
			'webdav' => new WebDavStorage($target),
			'sftp' => new SftpStorage($target),
			default => throw new RemoteFailure('Unknown storage type.'),
		};
	}

	/** Write, list and delete a probe file to prove the credentials work. */
	public function test(array $target): string {
		$storage = $this->storage($target);
		$probe = '.freesense-probe-' . bin2hex(random_bytes(4));
		$storage->put($probe, "FreeSense remote backup connectivity test\n");
		if (!in_array($probe, $storage->names(), true)) {
			throw new RemoteFailure('Upload worked but the file did not appear in the listing. Check the path or prefix.');
		}
		$storage->delete($probe);
		return 'Upload, listing and delete all succeeded.';
	}

	/** This firewall's backups on the target, newest first. @return list<string> */
	public function backups(array $target): array {
		$host = BackupBuilder::hostName($this->store->document());
		$own = array_values(array_filter($this->storage($target)->names(), static fn(string $name): bool => self::own($name, $host)));
		rsort($own, SORT_STRING);
		return $own;
	}

	/** Download one backup of this firewall and check it against its manifest when there is one. */
	public function fetch(array $target, string $name): string {
		if (!self::own($name, BackupBuilder::hostName($this->store->document()))) {
			throw new RemoteFailure('That file is not a backup of this firewall.');
		}
		$storage = $this->storage($target);
		$data = $storage->get($name);
		try {
			$manifest = $storage->get("$name.sha256");
		} catch (RemoteFailure) {
			return $data;
		}
		if (!hash_equals(strtolower((string)strtok($manifest, " \t\n")), hash('sha256', $data))) {
			throw new RemoteFailure('The downloaded file does not match its checksum manifest.');
		}
		return $data;
	}

	/**
	 * Back up to every enabled target, or to one target. Unless forced, a target that already has this configuration is
	 * skipped. One run at a time.
	 * @return array<string,array{status:string,message:string,name:string}> by target id
	 */
	public function run(?string $only = null, bool $force = false): array {
		return $this->locked(function () use ($only, $force): array {
			$xml = $this->store->read();
			$document = ConfigurationDocument::parse($xml);
			$settings = RemoteBackupSettings::read($document);
			if ($settings['passphrase'] === '') {
				throw new RuntimeException('No encryption passphrase is configured.');
			}
			$host = BackupBuilder::hostName($document);
			$hash = hash('sha256', $xml);
			$state = $this->state();
			$results = [];
			foreach (RemoteBackupSettings::targets($document) as $target) {
				$id = $target['id'];
				if ($only === null ? !$target['enable'] : $id !== $only) {
					continue;
				}
				$label = $target['descr'] !== '' ? $target['descr'] : $id;
				$entry = ['last_attempt' => time()] + ($state[$id] ?? []);
				$entry['last_attempt'] = time();
				if (!$force && ($entry['last_success_hash'] ?? '') === $hash) {
					$results[$id] = ['status' => 'skipped', 'message' => 'Configuration unchanged since the last upload.', 'name' => $label];
					$state[$id] = $entry;
					continue;
				}
				try {
					$file = $this->builder->build($xml, null, ['extra' => $target['include_extra'], 'ssh' => $target['include_sshkeys'],
						'passphrase' => $settings['passphrase']], time(), $this->iterations);
					$name = sprintf('%s-%s-%s.xml', $host, gmdate('Ymd-His'), substr($hash, 0, 8));
					$storage = $this->storage($target);
					$storage->put($name, $file['content']);
					$storage->put("$name.sha256", hash('sha256', $file['content']) . "  $name\n");
					$entry = ['last_success' => time(), 'last_success_hash' => $hash, 'last_file' => $name, 'last_error' => ''] + $entry;
					$cleanup = $this->prune($storage, $host, $target['retention']);
					$entry['last_error'] = $cleanup === '' ? '' : "Retention cleanup failed: $cleanup";
					$results[$id] = ['status' => 'ok', 'message' => trim("Uploaded $name. " . $entry['last_error']), 'name' => $label];
					syslog(LOG_NOTICE, "freesense: remote backup uploaded $name");
				} catch (Throwable $error) {
					$entry['last_error'] = $error instanceof RemoteFailure ? $error->getMessage() : 'The backup could not be built or uploaded.';
					$results[$id] = ['status' => 'failed', 'message' => $entry['last_error'], 'name' => $label];
					syslog(LOG_ERR, 'freesense: remote backup failed for target ' . $id . ': ' . $error->getMessage());
				}
				$state[$id] = $entry;
			}
			PrivateFile::replace($this->state . '/state.json', json_encode((object)$state, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
			$this->report($results, $settings['notify_success'], $host);
			return $results;
		});
	}

	/**
	 * The minute job: a scheduled run when its time has come, and the on-change run every five minutes.
	 * @return array<string,array{status:string,message:string,name:string}>
	 */
	public function due(int $now): array {
		$document = $this->store->document();
		$settings = RemoteBackupSettings::read($document);
		if (!$settings['enable'] || $settings['passphrase'] === ''
			|| !array_any(RemoteBackupSettings::targets($document), static fn(array $target): bool => $target['enable'])) {
			return [];
		}
		return self::scheduled($settings, $now) || ($settings['onchange'] && (int)date('i', $now) % 5 === 0) ? $this->run() : [];
	}

	/** Whether the schedule names this minute (local time). */
	public static function scheduled(array $settings, int $now): bool {
		$minute = (int)date('i', $now) === $settings['minute'];
		return match ($settings['frequency']) {
			'hourly' => $minute,
			'daily' => $minute && (int)date('G', $now) === $settings['hour'],
			'weekly' => $minute && (int)date('G', $now) === $settings['hour'] && (int)date('w', $now) === $settings['weekday'],
			default => false,
		};
	}

	public static function own(string $name, string $host): bool {
		return preg_match('/\A' . preg_quote($host, '/') . '-\d{8}-\d{6}-[0-9a-f]{8}\.xml\z/D', $name) === 1;
	}

	/** @return array<string,array<string,mixed>> last result by target id */
	public function state(): array {
		$text = @file_get_contents($this->state . '/state.json');
		$state = $text === false ? null : json_decode($text, true);
		return is_array($state) ? $state : [];
	}

	/** Only files this firewall wrote are ever deleted, and the newest is always kept. */
	private function prune(RemoteStorage $storage, string $host, int $keep): string {
		try {
			$names = $storage->names();
			$own = array_values(array_filter($names, static fn(string $name): bool => self::own($name, $host)));
			rsort($own, SORT_STRING);
			foreach (array_slice($own, max(1, $keep)) as $old) {
				$storage->delete($old);
				if (in_array("$old.sha256", $names, true)) {
					$storage->delete("$old.sha256");
				}
			}
		} catch (RemoteFailure $error) {
			return $error->getMessage();
		}
		return '';
	}

	private function report(array $results, bool $onSuccess, string $host): void {
		$failed = array_filter($results, static fn(array $result): bool => $result['status'] === 'failed');
		$uploaded = count(array_filter($results, static fn(array $result): bool => $result['status'] === 'ok'));
		if ($failed !== []) {
			$message = [Severity::Error, 'Remote configuration backup failed: ' . implode('; ',
				array_map(static fn(array $result): string => $result['name'] . ': ' . $result['message'], $failed))];
		} elseif ($uploaded > 0 && $onSuccess) {
			$message = [Severity::Info, "Remote configuration backup of $host uploaded to $uploaded target(s)."];
		} else {
			return;
		}
		try {
			$notify = $this->notify ?? function (Severity $severity, string $text): void {
				Dispatcher::standard($this->store)->send($severity, 'Remote Backup', $text, 'config', '/diagnostics/backup/remote');
			};
			$notify(...$message);
		} catch (Throwable) {
			// The state and the system log still record the result.
		}
	}

	private function locked(Closure $operation): mixed {
		if (!is_dir($this->state) && !mkdir($this->state, 0700, true) && !is_dir($this->state)) {
			throw new RuntimeException('Cannot create the remote backup state directory.');
		}
		$lock = fopen($this->state . '/lock', 'c');
		if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
			throw new RuntimeException('Another remote backup run is in progress.');
		}
		try {
			return $operation();
		} finally {
			fclose($lock);
		}
	}
}
