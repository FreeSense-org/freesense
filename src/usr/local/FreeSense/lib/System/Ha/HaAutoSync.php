<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;
use Throwable;

/**
 * The automatic synchronization (1.2 `rc.filter_synchronize` after each reload), run once a minute: whenever what would be
 * sent differs from what was last delivered, it is sent. A delivery the other node answered is not repeated; one that did
 * not arrive is retried later, a refused password much later so login protection does not lock this node out.
 */
final readonly class HaAutoSync {
	public const int RETRY = 300;
	public const int RETRY_REFUSED = 3600;

	/** @param ?Closure(Notice):void $notify */
	public function __construct(private HaSyncService $service, private HaSyncStatus $status, private ?Closure $notify = null) {}

	/** @return ?string what happened, null when nothing was due */
	public function run(DOMDocument $document, int $now): ?string {
		$settings = HaSyncSettings::read($document);
		if (!$settings->syncEnabled() || $settings->password === '' || $settings->sections === []) {
			return null;
		}
		$last = $this->status->read()['sync'];
		try {
			$digest = HaSyncService::digest($document, $this->service->payload($document));
		} catch (Throwable $error) {
			$message = $error instanceof DomainException ? $error->getMessage() : 'The configuration to synchronize could not be prepared.';
			if (($last['message'] ?? null) === $message) {
				return null;
			}
			$this->status->record('sync', $now, false, $message, details: ['delivered' => false]);
			return $this->report($message, $now);
		}
		if (($last['digest'] ?? null) === $digest && (($last['delivered'] ?? false) === true
			|| $now - $last['at'] < (($last['reason'] ?? '') === 'unauthorized' ? self::RETRY_REFUSED : self::RETRY))) {
			return null;
		}
		try {
			$result = $this->service->sync($document);
		} catch (HaPeerFailure | DomainException $error) {
			// A repeated failure of the same data is not announced again.
			return ($last['digest'] ?? null) === $digest && ($last['ok'] ?? true) === false ? $error->getMessage() : $this->report($error->getMessage(), $now);
		}
		return in_array($result['message'], [HaSyncService::SENT_FAILED, HaSyncService::SENT_HELD], true)
			? $this->report($result['message'], $now) : $result['message'];
	}

	private function report(string $message, int $now): string {
		try {
			($this->notify ?? static function (Notice $notice): void {
				NoticeInbox::standard()->add($notice);
			})(Notice::create(Severity::Warning, 'Configuration synchronization', substr($message, 0, 4000), $now, 'ha'));
		} catch (Throwable) {
			// The status card and the log still carry it.
		}
		return $message;
	}
}
