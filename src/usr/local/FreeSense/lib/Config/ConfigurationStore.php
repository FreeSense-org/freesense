<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Owns the fresh-install config.xml and its lock in a private configuration directory. */
namespace FreeSense\Config;

use Closure;
use DOMDocument;
use DOMElement;
use DomainException;
use InvalidArgumentException;
use RuntimeException;

final readonly class ConfigurationStore
{
	public const string INITIAL_XML =
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<freesense format=\"2.0\"><system><group><name>all</name><description>All Users</description><scope>system</scope><gid>1998</gid><member>0</member></group><group><name>admins</name><description>System Administrators</description><scope>system</scope><gid>1999</gid><member>0</member><priv>page-all</priv></group><user><name>admin</name><descr>System Administrator</descr><scope>system</scope><groupname>admins</groupname><uid>0</uid><priv>user-shell-access</priv></user><nextuid>2000</nextuid><nextgid>2000</nextgid></system><interfaces/><syslog><logdefaultblock/></syslog></freesense>\n";

	public function __construct(public string $directory)
	{
		if (!str_starts_with($directory, '/') || !is_dir($directory)) {
			throw new InvalidArgumentException('An existing absolute configuration directory is required.');
		}
	}

	public function initialize(): void
	{
		$this->locked(function (): void {
			if (file_exists($this->path())) {
				$this->read();
				return;
			}
			$this->replace(self::INITIAL_XML);
		});
	}

	/** Return an exact, restorable backup of a committed configuration. */
	public function read(): string
	{
		$xml = $this->contents();
		ConfigurationDocument::parse($xml);
		return $xml;
	}

	public function document(): DOMDocument
	{
		return ConfigurationDocument::parse($this->contents());
	}

	private function contents(): string
	{
		$xml = file_get_contents($this->path());
		if ($xml === false) {
			throw new RuntimeException('Cannot read the configuration.');
		}
		return $xml;
	}

	public function save(string $xml): void
	{
		ConfigurationDocument::parse($xml);
		$this->locked(fn () => $this->replace($xml));
	}

	public function restore(string $xml): void
	{
		$this->save($xml);
	}

	/** List prior valid configurations under the same lock used by writers. */
	public function recentBackups(): array
	{
		return $this->locked(fn () => $this->history()->descriptions($this->contents()));
	}

	public function backupIndex(): array
	{
		return $this->locked(function (): array {
			$current = $this->contents();
			clearstatcache(true, $this->path());
			$history = $this->history();
			return [
				'current' => gmdate('Y-m-d H:i:s \U\T\C', filemtime($this->path())),
				'revisions' => (object)$history->descriptions($current),
				'notes' => (object)$history->notes($current),
				'currentNote' => $this->revisionNote($current),
				'format' => ConfigurationDocument::FORMAT,
				'currentBytes' => strlen($current),
				'revisionBytes' => (object)$history->sizes($current),
				'retention' => $history->retention(),
			];
		});
	}

	public function compareBackup(string $id, bool $includeRestore = false, string $against = 'current'): array
	{
		return $this->locked(function () use ($id, $includeRestore, $against): array {
			$current = $this->contents();
			$changes = $this->history()->compare($current, $id, $against);
			return ['changes' => $changes] + ($includeRestore && $against === 'current' ? [
				'editRevision' => self::restoreRevision($current, $id),
				'canRestore' => array_any($changes, static fn(array $row): bool =>
					in_array($row['section'], ConfigurationHistory::NETWORK_SECTIONS, true)),
			] : []);
		});
	}

	private static function restoreRevision(string $current, string $id): string
	{
		return hash('sha256', "configuration-network-restore-v1\n" . $id . "\n" . $current);
	}

	/** Restore related network and policy sections together under the same lock as authorization. */
	public function restoreNetworkBackup(string $id, string $revision, callable $authorize): array
	{
		return $this->locked(function () use ($id, $revision, $authorize): array {
			$current = $this->contents();
			$document = ConfigurationDocument::parse($current);
			$authorize($document);
			if (!hash_equals(self::restoreRevision($current, $id), $revision)) {
				throw new DomainException('The configuration changed. Compare the selected revision again.');
			}
			$history = $this->history();
			$changes = $history->compare($current, $id);
			$sections = array_values(array_filter($changes, static fn(array $row): bool =>
				in_array($row['section'], ConfigurationHistory::NETWORK_SECTIONS, true)));
			if ($sections === []) {
				return ['restored' => []];
			}
			$source = ConfigurationDocument::parse($history->select($current, $id));
			$root = $document->documentElement;
			foreach (iterator_to_array($root->childNodes) as $node) {
				if ($node instanceof DOMElement && $node->namespaceURI === null && isset(ConfigurationHistory::NETWORK_SECTIONS[$node->tagName])) {
					$node->remove();
				}
			}
			foreach ($source->documentElement->childNodes as $node) {
				if ($node instanceof DOMElement && $node->namespaceURI === null && isset(ConfigurationHistory::NETWORK_SECTIONS[$node->tagName])) {
					$root->appendChild($document->importNode($node, true));
				}
			}
			$xml = $document->saveXML();
			if (!is_string($xml)) throw new RuntimeException('Could not serialize the restored configuration.');
			ConfigurationDocument::parse($xml);
			$this->replace($xml);
			return ['restored' => array_column($sections, 'section')];
		});
	}

	public function restoreBackup(string $id): void
	{
		$this->locked(function () use ($id): void {
			$xml = $this->history()->select($this->contents(), $id);
			$this->replace($xml);
		});
	}

	public function deleteBackup(string $id, callable $authorize): void
	{
		$this->locked(function () use ($id, $authorize): void {
			$current = $this->contents();
			$authorize(ConfigurationDocument::parse($current));
			$contents = $this->history()->without($current, $id);
			PrivateFile::replace($this->directory . '/config-history.json', $contents);
		});
	}

	public function setBackupRetention(?int $limit, string $revision, callable $authorize): void
	{
		$this->locked(function () use ($limit, $revision, $authorize): void {
			$current = $this->contents();
			$authorize(ConfigurationDocument::parse($current));
			$history = $this->history();
			$retention = $history->retention();
			if (!hash_equals($retention['editRevision'], $revision)) {
				throw new DomainException('Backup retention changed. Reload history before saving.');
			}
			if ($retention['limit'] !== $limit) {
				PrivateFile::replace($this->directory . '/config-history.json', $history->withLimit($current, $limit));
			}
		});
	}

	private function history(): ConfigurationHistory
	{
		return ConfigurationHistory::read($this->directory . '/config-history.json');
	}

	/** Serialize read-modify-write operations across independent processes. */
	public function update(callable $transform): void
	{
		$this->locked(function () use ($transform): void {
			$xml = $transform($this->read());
			ConfigurationDocument::parse($xml);
			$this->replace($xml);
		});
	}

	/**
	 * Replace the whole configuration under the writer lock (import, restore). The operation gets the current text (empty when
	 * there is none; it may be invalid, which a restore repairs), the history, and the commit it calls with the new text.
	 * @param callable(string, ConfigurationHistory, Closure(string): void): mixed $operation
	 */
	public function exchange(callable $operation): mixed
	{
		return $this->locked(fn () => $operation(file_exists($this->path()) ? $this->contents() : '', $this->history(),
			function (string $xml): void {
				ConfigurationDocument::parse($xml);
				$this->replace($xml);
			}));
	}

	/** Reconcile optional native work after the configuration commits while this transaction still owns the lock. */
	public function editDocument(callable $operation, ?callable $afterCommit = null): mixed
	{
		return $this->withLockedDocument(function (DOMDocument $doc) use ($operation, $afterCommit): mixed {
			$before = $doc->saveXML();
			$result = $operation($doc);
			$after = $doc->saveXML();
			if (!is_string($before) || !is_string($after)) {
				throw new RuntimeException('Could not serialize the configuration transaction.');
			}
			if ($before !== $after) {
				ConfigurationDocument::parse($after);
				$this->replace($after);
			}
			return $afterCommit === null ? $result : $afterCommit($doc, $result);
		});
	}

	/** Serialize native reconciliation against configuration changes made by other clients. */
	public function withLockedDocument(callable $operation): mixed
	{
		return $this->locked(fn () => $operation($this->document()));
	}

	private function path(): string
	{
		return $this->directory . '/config.xml';
	}

	private function locked(callable $operation): mixed
	{
		$lock = fopen($this->directory . '/config.lock', 'ce');
		if ($lock === false) {
			throw new RuntimeException('Cannot open the configuration lock.');
		}
		try {
			if (!chmod($this->directory . '/config.lock', 0600)) {
				throw new RuntimeException('Cannot protect the configuration lock.');
			}
			if (!flock($lock, LOCK_EX)) {
				throw new RuntimeException('Cannot acquire the configuration lock.');
			}
			return $operation();
		} finally {
			fclose($lock);
		}
	}

	/** The attribution recorded for exactly this configuration text, if any. */
	private function revisionNote(string $xml): ?array
	{
		$file = $this->directory . '/config-revision.json';
		try {
			$stored = file_exists($file) && !is_link($file) ? PrivateFile::read($file, 4096) : null;
			$record = $stored === null ? null : json_decode($stored, true, 4, JSON_THROW_ON_ERROR);
		} catch (\Throwable) {
			return null;
		}
		$note = is_array($record) ? ['user' => $record['user'] ?? null, 'description' => $record['description'] ?? null] : null;
		return is_array($record) && ($record['sha256'] ?? null) === hash('sha256', $xml) && ChangeAttribution::valid($note) ? $note : null;
	}

	/** Note who made the configuration just written; best effort, a failure never loses the change itself. */
	private function recordRevision(string $xml): void
	{
		$file = $this->directory . '/config-revision.json';
		try {
			$note = ChangeAttribution::current();
			if ($note === null) {
				if (file_exists($file) || is_link($file)) unlink($file);
				return;
			}
			PrivateFile::replace($file, json_encode(['sha256' => hash('sha256', $xml)] + $note, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE));
			// "Configuration changes" of the log settings (pinned `syslog/logconfigchanges`): one system log line per change.
			if (\FreeSense\System\Logs\LogPolicy::logsConfigChanges(ConfigurationDocument::parse($xml)) && openlog('freesense-config', LOG_PID, LOG_USER)) {
				syslog(LOG_NOTICE, 'Configuration changed by ' . $note['user'] . ': ' . $note['description']);
				closelog();
			}
		} catch (\Throwable) {
		}
	}

	private function replace(string $xml): void
	{
		if (file_exists($this->path())) {
			$previous = $this->contents();
			if ($previous === $xml) {
				return;
			}
			// An explicit trusted restore can repair an invalid primary configuration.
			try {
				ConfigurationDocument::parse($previous);
			} catch (InvalidArgumentException) {
				$previous = null;
			}
			if ($previous !== null && ($history = $this->history()->remember($previous, $this->revisionNote($previous))) !== null) {
				PrivateFile::replace($this->directory . '/config-history.json', $history);
			}
		}
		PrivateFile::replace($this->path(), $xml);
		$this->recordRevision($xml);
	}
}
