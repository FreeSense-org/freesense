<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Certificates\PkiSection;

/**
 * Test connection, Sync now and the automatic synchronization: the sending side. It signs in on the other node over HTTPS
 * (certificate pinned, or verified against the system authorities and the certificate authorities marked "trust" in
 * System > Certificates) and calls the receive command; the test asks it to validate without writing. Sections with
 * unapplied changes here are held back ({@see HaSendHold}). When the other node activated a new firewall policy, it is
 * reached once more over a new connection and told so; without that it restores its previous policy.
 * The result is recorded in {@see HaSyncStatus}. Callers pass the saved document; no configuration lock is held while
 * the network is used.
 */
final readonly class HaSyncService {
	public const string RECEIVE_PATH = '/api/v1/system/high-availability/apply';
	public const string RECEIVE_COMMAND = 'applyHaSyncPayload';
	public const string CONFIRM_PATH = '/api/v1/system/high-availability/apply/confirm';
	public const string CONFIRM_COMMAND = 'confirmHaSync';
	/** The field limit of the receive command's `payload` (ASCII JSON), kept in step with {@see SyncPayload::MAX_BYTES}. */
	public const int PAYLOAD_BYTES = 1300000;
	public const string SENT = 'The configuration was sent and applied on the other firewall.';
	public const string SENT_SAVED = 'The configuration was sent and saved on the other firewall.';
	public const string SENT_HELD = 'The configuration was sent. Sections with unapplied changes on this firewall were held back.';
	public const string SENT_FAILED = 'The configuration was sent, but the other firewall could not put all of it into effect.';
	public const string LOST = 'The other firewall activated the new policy but could not be reached again. It restores its previous policy within a few minutes.';

	/**
	 * @param Closure():int $clock
	 * @param ?Closure():void $delivered runs after the other node accepted a synchronization
	 */
	public function __construct(private HaPeerClient $client, private HaSyncStatus $status, private Closure $clock, private ?HaSendHold $hold = null,
		private ?Closure $delivered = null) {}

	public static function standard(ConfigurationStore $store): self {
		return new self(new HaPeerClient(new StreamHaPeerTransport()), new HaSyncStatus(), time(...), HaSendHold::standard($store),
			static function () use ($store): void {
				HaSyncPassword::promote($store);
			});
	}

	/**
	 * @return array<string,mixed> what the peer reported and the fingerprint it presented
	 * @throws DomainException when sync is not set up; {@see HaPeerFailure} when the peer or the channel refuses
	 */
	public function test(DOMDocument $document): array {
		return $this->exchange($document, 'test', true);
	}

	/**
	 * @return array<string,mixed>
	 * @throws DomainException|HaPeerFailure
	 */
	public function sync(DOMDocument $document): array {
		return $this->exchange($document, 'sync', false);
	}

	/**
	 * What would be sent now. Call without the configuration lock.
	 * @throws DomainException when sync is not set up or the data is too large
	 */
	public function payload(DOMDocument $document): SyncPayload {
		$settings = HaSyncSettings::read($document);
		if (!$settings->syncEnabled() || $settings->password === '') {
			throw new DomainException('Save the address, user name and password of the other firewall first.');
		}
		if ($settings->sections === []) {
			throw new DomainException('Select at least one section to synchronize.');
		}
		$held = $this->hold?->held($document, SyncPayload::selected($settings->sections)) ?? [];
		$payload = SyncPayload::build($document, $settings->sections, $settings->adminSync, held: $held);
		if (strlen($payload->json()) > self::PAYLOAD_BYTES) {
			throw new DomainException('The selected sections are too large for one synchronization. Select fewer sections.');
		}
		return $payload;
	}

	/** Names what a synchronization would deliver and where to. */
	public static function digest(DOMDocument $document, SyncPayload $payload): string {
		$settings = HaSyncSettings::read($document);
		return hash('sha256', json_encode([$payload->json(), $settings->syncToIp, $settings->username, hash('sha256', $settings->password),
			$settings->peerPin, $settings->tlsInsecure], JSON_THROW_ON_ERROR));
	}

	/** @return array<string,mixed> */
	private function exchange(DOMDocument $document, string $kind, bool $dryRun): array {
		$payload = $this->payload($document);
		$settings = HaSyncSettings::read($document);
		$json = $payload->json();
		$target = $this->target($document, $settings);
		$now = ($this->clock)();
		$digest = self::digest($document, $payload);
		try {
			[$answer, $fingerprint] = $this->client->run($target, $settings->username, $settings->password,
				static fn(HaPeerSession $session): array => $session->command(self::RECEIVE_PATH, self::RECEIVE_COMMAND, ['payload' => $json, 'dryrun' => $dryRun]));
			if (!$dryRun && is_string($answer['verify'] ?? null) && preg_match('/\A[0-9a-f]{64}\z/', $answer['verify']) === 1) {
				$this->confirm($document, $target, $settings, $answer['verify'], $fingerprint);
			}
		} catch (HaPeerFailure $failure) {
			$this->status->record($kind, $now, false, $failure->getMessage(), $failure->fingerprint, $payload->flags(), strlen($json), $target->trust(),
				['digest' => $digest, 'delivered' => false, 'reason' => $failure->reason]);
			throw $failure;
		}
		$applied = array_values(array_filter((array)($answer['applied'] ?? []), is_string(...)));
		$pending = array_values(array_filter((array)($answer['pending'] ?? []), is_string(...)));
		$results = self::results($answer['results'] ?? null, [...$payload->flags(), ...$payload->held]);
		$failed = array_any($results, static fn(array $result): bool => $result['state'] === HaSyncApplier::FAILED);
		$message = match (true) {
			$dryRun => 'The other firewall accepts the synchronization.',
			$failed => self::SENT_FAILED,
			$payload->held !== [] => self::SENT_HELD,
			$applied !== [] && $pending === [] => self::SENT,
			default => self::SENT_SAVED,
		};
		$this->status->record($kind, $now, !$failed, $message, $fingerprint, $payload->flags(), strlen($json), $target->trust(),
			$dryRun ? [] : ['results' => $results, 'held' => $payload->held, 'digest' => $digest, 'delivered' => true]);
		if (!$dryRun && $this->delivered !== null) {
			($this->delivered)();
		}
		return ['message' => $message, 'sections' => $payload->flags(), 'held' => $payload->held, 'applied' => $applied, 'pending' => $pending, 'results' => $results,
			'bytes' => strlen($json), 'fingerprint' => $fingerprint, 'trust' => $target->trust()];
	}

	/**
	 * Tell the other node, over a new connection under its new rules, that it is still reachable. A synchronized
	 * administrator password change means the new password signs in there now.
	 * @throws HaPeerFailure
	 */
	private function confirm(DOMDocument $document, HaPeerTarget $target, HaSyncSettings $settings, string $sha, string $fingerprint): void {
		$passwords = array_values(array_filter([(string)ConfigSection::find($document, 'hasync')->text('new_password'), $settings->password],
			static fn(string $password): bool => $password !== ''));
		foreach ($passwords as $password) {
			try {
				$this->client->run($target, $settings->username, $password,
					static fn(HaPeerSession $session): array => $session->command(self::CONFIRM_PATH, self::CONFIRM_COMMAND, ['sha' => $sha]));
				return;
			} catch (HaPeerFailure $failure) {
				if ($failure->reason !== 'unauthorized') {
					break;
				}
			}
		}
		throw new HaPeerFailure('unreachable_after_apply', self::LOST, $fingerprint);
	}

	/**
	 * The per-section receipt of the other node, reduced to the sections sent, the known states and a bounded message.
	 * @param list<string> $sent
	 * @return array<string,array{state:string,message:string}>
	 */
	private static function results(mixed $answer, array $sent): array {
		$results = [];
		foreach (is_array($answer) ? $answer : [] as $flag => $result) {
			if (in_array($flag, $sent, true) && is_array($result) && in_array($result['state'] ?? null, HaSyncApplier::STATES, true)
				&& is_string($result['message'] ?? null) && strlen($result['message']) <= 300 && preg_match('//u', $result['message']) === 1) {
				$results[$flag] = ['state' => $result['state'], 'message' => $result['message']];
			}
		}
		return $results;
	}

	private function target(DOMDocument $document, HaSyncSettings $settings): HaPeerTarget {
		return new HaPeerTarget($settings->syncToIp, AdminAccessConfig::listenerPort($document), $settings->peerPin, $settings->tlsInsecure,
			$settings->peerPin === '' && !$settings->tlsInsecure ? self::trustedAuthorities($document) : '');
	}

	/** The PEM text of every certificate authority marked "trust" in System > Certificates. */
	public static function trustedAuthorities(DOMDocument $document): string {
		$pem = '';
		foreach ((new PkiSection($document, 'ca'))->all() as $record) {
			if (array_key_exists('trust', $record)) {
				$pem .= PkiSection::pem($record, 'crt') . "\n";
			}
		}
		return $pem;
	}
}
