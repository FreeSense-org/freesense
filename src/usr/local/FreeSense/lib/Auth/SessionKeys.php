<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * Short-lived browser session keys. A session key is an ordinary apitoken record of the user, marked with an empty
 * `session` element, so it resolves the owner's current grants on every request. It has an absolute lifetime (the
 * record's `expires`) and an idle timeout. The last use is kept in the private file session-activity.json, not in
 * config.xml, and is refreshed at most once a minute.
 */
final readonly class SessionKeys {
	public const int LIFETIME = 28800;
	public const int IDLE = 1800;
	public const int MAX_PER_USER = 5;
	public const int REFRESH = 60;
	private const string ACTIVITY = 'session-activity.json';
	private const int MAX_ENTRIES = 1024;
	private const string BEARER = '/^Bearer fsk_([0-9a-f]{12})_([a-zA-Z0-9_-]{43})$/iD';

	public function __construct(private string $directory, private int $lifetime = self::LIFETIME, private int $idle = self::IDLE) {}

	/** Add a session key for the user to the document. The caller commits the document under the writer lock. */
	/**
	 * @param list<string> $groups names of the groups an external server reported; kept on the key so the grants of the matching remote groups apply
	 * @param bool $external the user has no local account: the key resolves its grants from the remote groups alone
	 */
	public function mint(DOMDocument $doc, string $username, int $now, array $groups = [], bool $external = false, bool $viaServer = false): array {
		$path = new DOMXPath($doc);
		// Sessions live in the API key list. A configuration without REST API settings gets the section, never its enable switch.
		$api = $path->query('/freesense/restapi')->item(0) ?? $doc->documentElement?->appendChild($doc->createElement('restapi'));
		if (!$api instanceof DOMElement) throw new RuntimeException('The REST API section cannot be created.');
		$gone = [];
		foreach (iterator_to_array($path->query('apitoken[session]', $api)) as $key) {
			$expires = $path->evaluate('string(expires)', $key);
			if ($path->evaluate('boolean(revoked)', $key) || !ctype_digit($expires) || (int)$expires <= $now) $gone[] = $this->drop($key);
		}
		$own = iterator_to_array($path->query('apitoken[session][username=' . DOMXPath::quote($username) . ']', $api));
		usort($own, static fn(DOMElement $a, DOMElement $b): int => (int)$a->getElementsByTagName('created')->item(0)?->textContent
			<=> (int)$b->getElementsByTagName('created')->item(0)?->textContent);
		while (count($own) >= self::MAX_PER_USER) $gone[] = $this->drop(array_shift($own));
		do {
			$id = bin2hex(random_bytes(6));
		} while ($path->evaluate('boolean(apitoken[id=' . DOMXPath::quote($id) . '])', $api));
		$suffix = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
		$key = $doc->createElement('apitoken');
		foreach (['username' => $username, 'id' => $id, 'hash' => hash('sha256', $suffix), 'descr' => 'Browser session',
			'created' => (string)$now, 'expires' => (string)($now + $this->lifetime), 'session' => ''] + ($external ? ['external' => ''] : []) as $name => $text) {
			$key->appendChild($doc->createElement($name))->textContent = $text;
		}
		if ($viaServer) $key->appendChild($doc->createElement('directoryauth'));
		$names = array_slice(array_values(array_unique(array_filter($groups, static fn(string $name): bool => $name !== '' && strlen($name) <= 128))), 0, 64);
		if ($names !== []) $key->appendChild($doc->createElement('extgroups'))->textContent = json_encode($names, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
		$api->appendChild($key);
		$this->activity([$id => $now], array_filter($gone));
		return ['id' => $id, 'token' => 'fsk_' . $id . '_' . $suffix, 'expires' => $now + $this->lifetime, 'idle' => $this->idle];
	}

	/** Remove the session key named by the Authorization header. Another kind of key is left alone. */
	public function revoke(DOMDocument $doc, string $header): ?string {
		if (!preg_match(self::BEARER, trim($header), $match)) return null;
		$path = new DOMXPath($doc);
		$keys = $path->query("/freesense/restapi/apitoken[id='{$match[1]}'][session]");
		$key = $keys->length === 1 ? $keys->item(0) : null;
		if (!$key instanceof DOMElement || !hash_equals($path->evaluate('string(hash)', $key), hash('sha256', $match[2]))) return null;
		$id = $this->drop($key);
		$this->activity([], [$id]);
		return $id;
	}

	/**
	 * The live browser sessions of a user, newest first, for the account page. `lastActive` is the last request the idle timeout saw.
	 * @return list<array{id:string,created:int,lastActive:int,expires:int,idleExpires:int}>
	 */
	public function ownedBy(DOMDocument $doc, string $username, int $now): array {
		$path = new DOMXPath($doc);
		try {
			$activity = $this->read();
		} catch (RuntimeException) {
			$activity = [];
		}
		$rows = [];
		foreach ($path->query('/freesense/restapi/apitoken[session][username=' . DOMXPath::quote($username) . ']') as $key) {
			$id = $path->evaluate('string(id)', $key);
			$created = $path->evaluate('string(created)', $key);
			$expires = $path->evaluate('string(expires)', $key);
			if ($path->evaluate('boolean(revoked)', $key) || !ctype_digit($created) || !ctype_digit($expires) || (int)$expires <= $now) continue;
			$last = $activity[$id] ?? (int)$created;
			if ($now - $last > $this->idle) continue;
			$rows[] = ['id' => $id, 'created' => (int)$created, 'lastActive' => $last, 'expires' => (int)$expires, 'idleExpires' => $last + $this->idle];
		}
		usort($rows, static fn(array $a, array $b): int => $b['created'] <=> $a['created']);
		return $rows;
	}

	/** Sign one session of the user out. False when the user has no such session. */
	public function end(DOMDocument $doc, string $username, string $id): bool {
		$path = new DOMXPath($doc);
		$keys = $path->query('/freesense/restapi/apitoken[session][username=' . DOMXPath::quote($username) . '][id=' . DOMXPath::quote($id) . ']');
		if ($keys->length !== 1 || !$keys->item(0) instanceof DOMElement) return false;
		$this->activity([], [$this->drop($keys->item(0))]);
		return true;
	}

	/** Remove every session key of a user (password change, disabled account). Returns the removed key IDs. */
	public static function removeOwned(DOMDocument $doc, string $username): array {
		$removed = [];
		$path = new DOMXPath($doc);
		foreach (iterator_to_array($path->query('/freesense/restapi/apitoken[session][username=' . DOMXPath::quote($username) . ']')) as $key) {
			$removed[] = $path->evaluate('string(id)', $key);
			$key->parentNode->removeChild($key);
		}
		return $removed;
	}

	/** False when the credential is a session key that has been idle too long; other credentials are not affected. */
	public function active(DOMDocument $doc, string $header, int $now): bool {
		if (!preg_match(self::BEARER, trim($header), $match)) return true;
		$path = new DOMXPath($doc);
		$keys = $path->query("/freesense/restapi/apitoken[id='{$match[1]}'][session]");
		if ($keys->length !== 1) return true;
		$created = $path->evaluate('string(created)', $keys->item(0));
		try {
			$last = $this->read()[$match[1]] ?? (ctype_digit($created) ? (int)$created : 0);
			if ($now - $last > $this->idle) return false;
			if ($now - $last >= self::REFRESH) $this->activity([$match[1] => $now], []);
		} catch (RuntimeException) {
			return false;
		}
		return true;
	}

	private function drop(DOMElement $key): string {
		$id = (new DOMXPath($key->ownerDocument))->evaluate('string(id)', $key);
		$key->parentNode->removeChild($key);
		return $id;
	}

	/** @return array<string,int> */
	private function read(): array {
		$bytes = PrivateFile::read($this->directory . '/' . self::ACTIVITY, 262144);
		$stored = $bytes === null ? [] : json_decode($bytes, true);
		// PHP turns a key ID of digits only into an integer array key.
		return is_array($stored) ? array_filter($stored, static fn(mixed $time, int|string $id): bool => is_int($time)
			&& preg_match('/\A[0-9a-f]{12}\z/', (string)$id) === 1, ARRAY_FILTER_USE_BOTH) : [];
	}

	private function activity(array $set, array $forget): void {
		if ($set === [] && $forget === []) return;
		$path = $this->directory . '/session.lock';
		$lock = fopen($path, 'ce');
		if ($lock === false || !chmod($path, 0600) || !flock($lock, LOCK_EX)) throw new RuntimeException('Cannot lock the session activity.');
		try {
			$entries = array_diff_key($this->read(), array_flip($forget));
			foreach ($set as $id => $time) $entries[$id] = $time;
			arsort($entries);
			PrivateFile::replace($this->directory . '/' . self::ACTIVITY, json_encode(array_slice($entries, 0, self::MAX_ENTRIES, true), JSON_THROW_ON_ERROR) . "\n");
		} finally {
			fclose($lock);
		}
	}
}
