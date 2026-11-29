<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use Throwable;

/**
 * The receiving node of the configuration sync puts the received sections into effect, as the pinned XMLRPC restore did after it
 * wrote them, each through its own owner: users and groups go through the account transaction (the FreeBSD accounts change with
 * the saved document, or nothing is saved), services are applied by {@see HaServiceOwners}, and the firewall sections are
 * activated together through {@see HaPolicyGate}. The sender only sends firewall sections it runs itself, so the activated
 * policy is its confirmed one. Unapplied firewall changes made on this node are never activated: the received sections are
 * then saved and reported as failed. A new policy waits for the sender to reach this node again ({@see HaStandbyWatch}).
 * As pinned, a service whose received settings did not change is not applied again.
 * Each section reports applied, saved, held or failed with a fixed message; native diagnostics stay out of it.
 */
final readonly class HaSyncApplier {
	public const string APPLIED = 'applied';
	public const string SAVED = 'saved';
	public const string FAILED = 'failed';
	public const string HELD = 'held';
	public const array STATES = [self::APPLIED, self::SAVED, self::FAILED, self::HELD];
	public const string USERS = 'synchronizeusers';
	public const int VERIFY_SECONDS = 180;
	public const string FAILURE = 'Saved, but applying it failed on this firewall. Apply it there.';
	public const string HELD_MESSAGE = 'Not sent: the sending firewall has unapplied changes there. Apply them on the sending firewall.';
	public const string ACTIVATED = 'The received firewall policy is active.';
	public const string UNCHANGED = 'The firewall already runs the received policy.';
	public const string OWN_DRAFT = 'Saved, not activated: this firewall already had unapplied firewall changes of its own. Review and apply the firewall policy here.';
	public const string NOT_ACTIVATED = 'Saved, but the received firewall policy could not be activated on this firewall. It still runs the previous one. Review and apply it here.';
	public const string REFUSED = 'Saved, not activated: this policy was rolled back before because the sending firewall could not reach this one with it.';
	/** The sections whose services read certificates, so a changed certificate applies them again. */
	private const array USES_CERTIFICATES = ['synchronizednsforwarder', 'synchronizeipsec', 'synchronizeopenvpn', 'synchronizecaptiveportal'];
	public const string CERTIFICATES = 'Saved. A service that uses a certificate reads it when it is applied or restarted.';
	/** The order the received sections take effect in: what others depend on first. 'firewall' stands for SyncSections::FIREWALL. */
	private const array ORDER = ['synchronizeauthservers', 'synchronizecerts', 'synchronizevirtualip', 'synchronizestaticroutes', 'firewall',
		'synchronizednsforwarder', 'synchronizedhcpd', 'synchronizekea6', 'synchronizedhcrelay', 'synchronizedhcrelay6', 'synchronizeipsec',
		'synchronizeopenvpn', 'synchronizecaptiveportal', 'synchronizewol'];

	/**
	 * @param ?Closure(callable(DOMDocument):list<string>):list<string> $accounts runs the receive inside the account transaction
	 * @param array<string,Closure(ConfigurationStore,DOMDocument):string> $owners the native apply of a section after the commit,
	 *   given the document as it was before; returns the message
	 * @param ?Closure():int $clock
	 * @param ?Closure(Notice):void $notify
	 */
	public function __construct(private ?Closure $accounts, private array $owners, private ?HaPolicyGate $gate = null,
		private HaStandbyState $state = new HaStandbyState(), private ?Closure $clock = null, private ?Closure $notify = null) {}

	public static function standard(ConfigurationStore $store): self {
		return new self(
			static fn(callable $receive): array => (new AccountService($store, new AccountOs()))->applyDocumentChange($receive),
			HaServiceOwners::standard(),
			FirewallPolicyGate::standard($store));
	}

	/**
	 * Save the received sections under the configuration lock, then put each into effect.
	 * @param callable(DOMDocument):void $authorize
	 * @return array{applied:list<string>,pending:list<string>,results:array<string,array{state:string,message:string}>,verify?:string}
	 * @throws \InvalidArgumentException|\DomainException from the receiver; nothing was saved
	 */
	public function receive(ConfigurationStore $store, HaSyncReceiver $receiver, string $json, callable $authorize): array {
		// The grant is checked before the payload is decoded or any account is read; the transaction checks it again under the lock.
		$before = $store->document();
		$authorize($before);
		$receiver->guard($before);
		$payload = self::decode($json);
		$flags = $payload?->flags() ?? [];
		$firewall = array_values(array_intersect($flags, SyncSections::FIREWALL));
		// Read before anything is written: afterwards the received sections and local drafts cannot be told apart.
		$policy = $firewall === [] || $this->gate === null ? null : $this->policyState();
		$work = static function (DOMDocument $document) use ($authorize, $receiver, $json): array {
			$authorize($document);
			return $receiver->receive($document, $json);
		};
		$users = $this->accounts !== null && in_array(self::USERS, $flags, true);
		$applied = $users ? ($this->accounts)($work) : $store->editDocument($work);
		// A node that took settings from its peer is configured: its next sign-in is not sent to the Setup Guide.
		(new SetupGuideMarker($store->directory))->clear();
		$record = $this->state->read();
		// The sender reached this node again, so whatever was waiting for that proof is confirmed.
		$change = ['verify' => null];
		$results = [];
		if (in_array(self::USERS, $applied, true)) {
			$results[self::USERS] = $users ? self::result(self::APPLIED, 'The FreeBSD accounts follow the received users and groups.')
				: self::result(self::SAVED, 'Saved.');
		}
		foreach (self::ORDER as $step) {
			if ($step === 'firewall') {
				if ($firewall !== []) {
					$outcome = $this->activate($policy, $record, $change, $firewall);
					$results += array_fill_keys($firewall, $outcome);
				}
			} elseif (in_array($step, $applied, true)) {
				$last = $record['results'][$step] ?? null;
				$results[$step] = ($last['state'] ?? null) === self::APPLIED && self::content($before, $step) === self::content($store->document(), $step)
					? $last : $this->own($store, $before, $step);
			}
		}
		$held = $payload?->held ?? [];
		$results += array_fill_keys($held, self::result(self::HELD, self::HELD_MESSAGE));
		$this->state->write(['at' => $this->now(), 'results' => $results] + $change);
		if (array_any($results, static fn(array $result): bool => $result['state'] === self::FAILED)) {
			$this->notice('Configuration sync: received settings not applied', implode(' ', array_unique(array_column(
				array_filter($results, static fn(array $result): bool => $result['state'] === self::FAILED), 'message'))));
		}
		$pending = array_keys(array_filter($results, static fn(array $result): bool => $result['state'] !== self::APPLIED));
		return ['applied' => $applied, 'pending' => $pending, 'results' => $results]
			+ (($change['verify'] ?? null) === null ? [] : ['verify' => $change['verify']['sha']]);
	}

	/** The configuration a section's service reads. */
	private static function content(DOMDocument $document, string $flag): string {
		$parts = SyncSections::standard()->find($flag)->parts;
		if (in_array($flag, self::USES_CERTIFICATES, true)) {
			$parts = [...$parts, ['', 'ca'], ['', 'cert'], ['', 'crl']];
		}
		$path = new DOMXPath($document);
		$content = '';
		foreach ($parts as [$parent, $tag]) {
			foreach ($path->query($parent === '' ? "/*/$tag" : "/*/$parent/$tag") as $node) {
				$content .= $node->C14N();
			}
		}
		return $content;
	}

	/** @return array{state:string,message:string} */
	private function own(ConfigurationStore $store, DOMDocument $before, string $flag): array {
		if (!isset($this->owners[$flag])) {
			return self::result(self::SAVED, $flag === 'synchronizecerts' ? self::CERTIFICATES : 'Saved.');
		}
		try {
			return self::result(self::APPLIED, ($this->owners[$flag])($store, $before));
		} catch (Throwable) {
			return self::result(self::FAILED, self::FAILURE);
		}
	}

	/**
	 * @param ?array{clean:bool,fingerprint:string,active:?string} $before this node's firewall before the receive
	 * @param array<string,mixed> $record the standby state
	 * @param array<string,mixed> $change the standby state to write
	 * @param list<string> $flags
	 * @return array{state:string,message:string}
	 */
	private function activate(?array $before, array $record, array &$change, array $flags): array {
		if ($this->gate === null || $before === null) {
			return self::result(self::FAILED, self::NOT_ACTIVATED);
		}
		// Drafts that an earlier sync saved and could not activate are replaced by this one; anything else is the operator's.
		if (!$before['clean'] && $before['fingerprint'] !== $record['syncDraft']) {
			$change['syncDraft'] = null;
			return self::result(self::FAILED, self::OWN_DRAFT);
		}
		$after = $this->policyState();
		if ($after !== null && $after['fingerprint'] === $record['refused']) {
			$change['syncDraft'] = $after['fingerprint'];
			return self::result(self::FAILED, self::REFUSED);
		}
		if ($after !== null && $after['clean']) {
			$change['syncDraft'] = null;
			return self::result(self::APPLIED, self::UNCHANGED);
		}
		try {
			$done = $this->gate->activate();
		} catch (Throwable) {
			$change['syncDraft'] = $after['fingerprint'] ?? null;
			return self::result(self::FAILED, self::NOT_ACTIVATED);
		}
		$change['syncDraft'] = null;
		$change['refused'] = null;
		if ($done['previous'] !== null) {
			$change['verify'] = ['sha' => $done['sha'], 'previous' => $done['previous'], 'deadline' => $this->now() + self::VERIFY_SECONDS, 'flags' => $flags];
		}
		return self::result(self::APPLIED, self::ACTIVATED);
	}

	private function policyState(): ?array {
		try {
			return $this->gate?->state();
		} catch (Throwable) {
			return null;
		}
	}

	private function now(): int {
		return $this->clock === null ? time() : ($this->clock)();
	}

	private function notice(string $subject, string $body): void {
		try {
			($this->notify ?? static function (Notice $notice): void {
				NoticeInbox::standard()->add($notice);
			})(Notice::create(Severity::Warning, $subject, substr($body, 0, 4000), $this->now(), 'ha'));
		} catch (Throwable) {
			// The receipt and the standby state still carry it.
		}
	}

	/** @return array{state:string,message:string} */
	private static function result(string $state, string $message): array {
		return ['state' => $state, 'message' => $message];
	}

	/** An undecodable payload names nothing (the receiver refuses it). */
	private static function decode(string $json): ?SyncPayload {
		$data = json_decode($json, true, 8);
		if (!is_array($data)) {
			return null;
		}
		try {
			return SyncPayload::decode($data);
		} catch (\InvalidArgumentException) {
			return null;
		}
	}
}
