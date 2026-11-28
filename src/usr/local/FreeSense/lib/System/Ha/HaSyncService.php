<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Certificates\PkiSection;

/**
 * Test connection and Sync now: the sending side of the configuration sync. Both sign in on the other node over HTTPS (certificate
 * pinned, or verified against the system authorities and the certificate authorities marked "trust" in System > Certificates)
 * and call the receive command; the test asks it to validate without writing. The result is recorded in {@see HaSyncStatus}.
 * Callers pass the saved document; no configuration lock is held while the network is used.
 */
final readonly class HaSyncService {
	public const string RECEIVE_PATH = '/api/v1/system/high-availability/apply';
	public const string RECEIVE_COMMAND = 'applyHaSyncPayload';
	/** The field limit of the receive command's `payload` (ASCII JSON), kept in step with {@see SyncPayload::MAX_BYTES}. */
	public const int PAYLOAD_BYTES = 1300000;

	/** @param Closure():int $clock */
	public function __construct(private HaPeerClient $client, private HaSyncStatus $status, private Closure $clock) {}

	public static function standard(): self {
		return new self(new HaPeerClient(new StreamHaPeerTransport()), new HaSyncStatus(), time(...));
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

	/** @return array<string,mixed> */
	private function exchange(DOMDocument $document, string $kind, bool $dryRun): array {
		$settings = HaSyncSettings::read($document);
		if (!$settings->syncEnabled() || $settings->password === '') {
			throw new DomainException('Save the address, user name and password of the other firewall first.');
		}
		if ($settings->sections === []) {
			throw new DomainException('Select at least one section to synchronize.');
		}
		$payload = SyncPayload::build($document, $settings->sections, $settings->adminSync);
		$json = $payload->json();
		if (strlen($json) > self::PAYLOAD_BYTES) {
			throw new DomainException('The selected sections are too large for one synchronization. Select fewer sections.');
		}
		$target = $this->target($document, $settings);
		$now = ($this->clock)();
		try {
			[$answer, $fingerprint] = $this->client->run($target, $settings->username, $settings->password,
				static fn(HaPeerSession $session): array => $session->command(self::RECEIVE_PATH, self::RECEIVE_COMMAND, ['payload' => $json, 'dryrun' => $dryRun]));
		} catch (HaPeerFailure $failure) {
			$this->status->record($kind, $now, false, $failure->getMessage(), $failure->fingerprint, $payload->flags(), strlen($json), $target->trust());
			throw $failure;
		}
		$applied = array_values(array_filter((array)($answer['applied'] ?? []), is_string(...)));
		$pending = array_values(array_filter((array)($answer['pending'] ?? []), is_string(...)));
		$results = self::results($answer['results'] ?? null, $payload->flags());
		$message = match (true) {
			$dryRun => 'The other firewall accepts the synchronization.',
			$applied !== [] && $pending === [] => 'The configuration was sent and applied on the other firewall.',
			default => 'The configuration was sent and saved on the other firewall.',
		};
		$this->status->record($kind, $now, true, $message, $fingerprint, $payload->flags(), strlen($json), $target->trust());
		return ['message' => $message, 'sections' => $payload->flags(), 'applied' => $applied, 'pending' => $pending, 'results' => $results, 'bytes' => strlen($json),
			'fingerprint' => $fingerprint, 'trust' => $target->trust()];
	}

	/**
	 * The per-section receipt of the other node, reduced to the sections sent, the known states and a bounded message.
	 * @param list<string> $sent
	 * @return array<string,array{state:string,message:string}>
	 */
	private static function results(mixed $answer, array $sent): array {
		$results = [];
		foreach (is_array($answer) ? $answer : [] as $flag => $result) {
			if (in_array($flag, $sent, true) && is_array($result) && in_array($result['state'] ?? null, [HaSyncApplier::APPLIED, HaSyncApplier::SAVED, HaSyncApplier::FAILED], true)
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
