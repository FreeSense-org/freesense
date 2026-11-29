<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use FreeSense\System\AtomicTextFile;
use RuntimeException;

/**
 * What the receiving node knows about the last configuration it received, kept beside the configuration (never in it, so
 * the other node cannot overwrite it): the result per switch, the switches the sender held back, and the firewall policy
 * bookkeeping. `syncDraft` names saved but not activated policy that came from a sync (a later sync may activate it,
 * unlike a local draft), `refused` a policy that was rolled back, and `verify` an activation the sender has not yet
 * confirmed that it can still reach.
 */
final readonly class HaStandbyState {
	public const string DEFAULT_PATH = '/var/db/freesense/ha-standby.json';

	public function __construct(private string $path = self::DEFAULT_PATH, private AtomicTextFile $file = new AtomicTextFile()) {}

	/**
	 * @return array{at:?int,results:array<string,array{state:string,message:string}>,syncDraft:?string,refused:?string,
	 *   verify:?array{sha:string,previous:?string,deadline:int,flags:list<string>}}
	 */
	public function read(): array {
		$text = $this->file->read($this->path);
		$data = $text === null ? null : json_decode($text, true, 8);
		$data = is_array($data) ? $data : [];
		$verify = $data['verify'] ?? null;
		return ['at' => is_int($data['at'] ?? null) ? $data['at'] : null,
			'results' => is_array($data['results'] ?? null) ? $data['results'] : [],
			'syncDraft' => is_string($data['syncDraft'] ?? null) ? $data['syncDraft'] : null,
			'refused' => is_string($data['refused'] ?? null) ? $data['refused'] : null,
			'verify' => is_array($verify) && is_string($verify['sha'] ?? null) && is_int($verify['deadline'] ?? null) && is_array($verify['flags'] ?? null) ? $verify : null];
	}

	/** @param array<string,mixed> $changes */
	public function write(array $changes): void {
		try {
			$this->file->write($this->path, json_encode($changes + $this->read(), JSON_THROW_ON_ERROR), 0600);
		} catch (RuntimeException) {
			// The received configuration is saved either way; the receipt the sender gets still reports it.
		}
	}
}
