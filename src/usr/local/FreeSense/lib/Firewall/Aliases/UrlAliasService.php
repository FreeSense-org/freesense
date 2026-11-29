<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Automatic\BogonTables;
use FreeSense\Firewall\Automatic\Ipv6Blocking;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;
use Throwable;

/** Keep the downloaded aliases current: the scheduled run, `freesense-url-alias update` and a saved alias all pass here. */
final readonly class UrlAliasService {
	public const string LOAD_FAILED = 'The packet filter refused the list.';

	/**
	 * @param Closure(string, string, int):void|null $fetch replaces the download, which otherwise follows the saved settings
	 * @param ?Closure():?PolicyActivation $firewall
	 * @param ?Closure(Notice):void $notify
	 */
	public function __construct(private ConfigurationStore $store, private UrlTables $tables = new UrlTables(), private ?Closure $fetch = null,
		private ?Closure $firewall = null, private ?Closure $notify = null, private ?Closure $resolve = null) {}

	public function refresher(DOMDocument $doc): UrlAliasRefresher {
		return new UrlAliasRefresher($this->tables, $this->fetch ?? UrlDownload::fromDocument($doc)->fetch(...),
			$this->resolve ?? UrlList::resolveHost(...), self::tableRoom($doc));
	}

	/** The entries the packet filter has left for URL lists: its limit less the bogon tables of "Block bogon networks". */
	private static function tableRoom(DOMDocument $doc): int {
		$room = PfOptionsConfig::compiled($doc)->maximumTableEntries ?? UrlAliasRefresher::DEFAULT_TABLE_ENTRIES;
		if (BogonTables::devices($doc) === []) return $room;
		foreach (Ipv6Blocking::fromDocument($doc) === null ? [BogonTables::TABLE4, BogonTables::TABLE6] : [BogonTables::TABLE4] as $table) {
			$room -= substr_count((string)@file_get_contents((new BogonTables())->file($table)), "\n");
		}
		return max(0, $room);
	}

	/** @return array<string,array{changed:bool,error:string,entries:int}> by alias */
	public function update(bool $force = false, ?string $only = null, ?int $now = null): array {
		$now ??= time();
		$doc = $this->store->document();
		$refresher = $this->refresher($doc);
		$results = [];
		foreach (UrlAliases::entries($doc) as $alias) {
			if ($only !== null && $alias->name !== $only) continue;
			$due = $force || $refresher->due($alias, $now);
			// A stored address list is put into the live table on every run, so a refused or lost load never lasts.
			if (!$due && ($alias->ports() || !$this->tables->stored($alias->name))) continue;
			$previous = $refresher->status()[$alias->name]['error'] ?? '';
			$activation = $this->firewall === null ? PolicyActivation::forStore($this->store) : ($this->firewall)();
			$clean = $this->clean($activation);
			$failed = !$alias->ports() && $this->tables->loadFailed($alias->name);
			$result = $due ? $refresher->refresh($alias, $this->storePorts(...), $now) : null;
			$loadError = $this->load($alias, $activation);
			if (($result['changed'] ?? false) || (!$alias->ports() && $this->tables->loadFailed($alias->name) !== $failed)) {
				$this->enforce($alias, $activation, $clean);
			}
			if ($result !== null && $result['error'] !== '' && $previous === '') {
				$this->notice($alias, $result['error']);
			}
			if ($loadError !== '') {
				if (!$failed) $this->notice($alias, $loadError);
				$result = ['changed' => $result['changed'] ?? false, 'error' => $loadError, 'entries' => $result['entries']
					?? ($refresher->status()[$alias->name]['entries'] ?? 0)];
			}
			if ($result !== null) $results[$alias->name] = $result;
		}
		if ($only === null) {
			$refresher->prune($this->store->document());
			$this->reportUnenforced($this->store->document());
		}
		return $results;
	}

	/** Put the stored list into the live table of a running firewall; the reason when the packet filter refused it. */
	private function load(UrlAlias $alias, ?PolicyActivation $activation): string {
		if ($alias->ports()) return '';
		try {
			if (!($activation?->status()['native']['empty'] ?? true)) $this->tables->load($alias->name);
			return '';
		} catch (Throwable $error) {
			syslog(LOG_ERR, 'FreeSense: ' . $error->getMessage());
			return self::LOAD_FAILED;
		}
	}

	/** A standing critical notice for as long as an enabled block rule matches a list that is not in the packet filter. */
	private function reportUnenforced(DOMDocument $doc): void {
		$aliases = UrlAliases::entries($doc);
		if ($aliases === []) return;
		$names = [];
		foreach (StoredPolicy::fromDocument($doc)['rules'] as $rule) {
			if (($rule['enabled'] ?? true) === false || !in_array($rule['action'] ?? '', ['block', 'reject'], true)) continue;
			foreach (['source', 'destination'] as $side) {
				$name = substr((string)($rule[$side] ?? ''), 1);
				if (!($rule[$side . '_not'] ?? false) && isset($aliases[$name]) && !$aliases[$name]->ports()
					&& (!$this->tables->stored($name) || $this->tables->loadFailed($name))) {
					$names[$name] = true;
				}
			}
		}
		if ($names === []) return;
		ksort($names, SORT_STRING);
		$this->send(Notice::create(Severity::Critical, 'Block rules are not enforced', 'Block rules using these aliases do not stop their '
			. 'addresses, because the list was never downloaded or the packet filter refused it: ' . implode(', ', array_keys($names))
			. '. FreeSense retries every 15 minutes.', time(), 'firewall'));
	}

	private function send(Notice $notice): void {
		try {
			($this->notify ?? static function (Notice $notice): void {
				NoticeInbox::standard()->add($notice);
			})($notice);
		} catch (Throwable) {
			// The syslog line below still records it.
		}
		syslog(LOG_WARNING, "FreeSense: $notice->body");
	}

	/** After a save: keep the list just downloaded and refill the table the running rules may already use. */
	public function saved(UrlAlias $alias, array $entries): void {
		$this->refresher($this->store->document())->record($alias, $entries, time());
		if (!$alias->ports()) {
			try {
				$this->tables->load($alias->name);
			} catch (Throwable) {
				// No firewall rules use the table yet; the next activation fills it.
			}
		}
	}

	private function storePorts(UrlAlias $alias, array $entries): void {
		$this->store->editDocument(static function (DOMDocument $doc) use ($alias, $entries): array {
			// The alias may have been edited or removed while it was downloading.
			$saved = UrlAliases::entries($doc)[$alias->name] ?? null;
			if ($saved?->source() === $alias->source()) {
				UrlAliases::put($doc, null, UrlAlias::of($saved->name, $saved->type, $saved->urls, $saved->days, $entries));
			}
			return [];
		});
	}

	/** The saved policy is the running one, so a changed list may be applied without taking a pending edit with it. */
	private function clean(?PolicyActivation $activation): bool {
		try {
			$status = $activation?->status();
			return $status !== null && $status['active_sha256'] !== null && $status['pending_sha256'] === null
				&& $status['configured_sha256'] === $status['active_sha256'];
		} catch (Throwable) {
			return false;
		}
	}

	/** A first list, a changed port list or a changed load result changes the compiled policy: apply it. */
	private function enforce(UrlAlias $alias, ?PolicyActivation $activation, bool $clean): void {
		try {
			$status = $activation?->status();
			if ($clean && $status !== null && $status['configured_sha256'] !== null && $status['configured_sha256'] !== $status['active_sha256']) {
				$activation->apply($status['configured_sha256']);
			}
		} catch (Throwable $error) {
			syslog(LOG_WARNING, "FreeSense: the updated alias $alias->name is not in effect yet: " . $error->getMessage());
		}
	}

	private function notice(UrlAlias $alias, string $error): void {
		$kept = $alias->ports() ? $alias->members !== [] : $this->tables->stored($alias->name);
		$body = "The list of the alias $alias->name could not be updated. $error " . match (true) {
			$error === self::LOAD_FAILED => 'Pass rules that invert it are held back until it loads.',
			$kept => 'The last good list stays in effect.',
			default => 'It has never been downloaded: rules using it match nothing from it.',
		};
		$this->send(Notice::create(Severity::Warning, 'Alias list not updated', $body, time(), 'firewall'));
	}
}
