<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use DOMDocument;
use DomainException;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;

/**
 * System > REST API settings: the pinned `restapi/allowednetworks`, `restapi/log_level`, `restapi/log_days` and
 * `restapi/log_mb`. The pinned `enable` (read by the router as the management API master switch), `allowhttp`, `noguiapi`
 * and the `apilistener` and `apitoken` lists are neither shown nor changed here: 2.0 serves WebUI and API on one TLS listener.
 */
final readonly class RestApiSettings {
	public const array LEVELS = ['off', 'failures', 'changes', 'all'];
	public const string DEFAULT_LEVEL = 'failures';
	public const int DEFAULT_DAYS = 30;
	public const int DEFAULT_MEGABYTES = 10;
	public const int MAX_DAYS = 365;
	public const int MAX_MEGABYTES = 500;
	public const string ERROR_LOCKOUT = 'These networks do not include the address you are using now, so saving would lock you out of the API.';

	/** @param list<string> $networks */
	public function __construct(public array $networks, public string $logLevel, public int $logDays, public int $logMegabytes) {}

	public static function read(DOMDocument $document): self {
		$section = ConfigSection::find($document, 'restapi');
		$level = (string)$section->text('log_level');
		$number = static fn(?string $text, int $default, int $max): int => $text !== null && preg_match('/\A[1-9][0-9]{0,3}\z/', $text) === 1
			&& (int)$text <= $max ? (int)$text : $default;
		return new self(array_values(array_filter(RestApiNetworks::split((string)$section->text('allowednetworks')), RestApiNetworks::valid(...))),
			in_array($level, self::LEVELS, true) ? $level : self::DEFAULT_LEVEL,
			$number($section->text('log_days'), self::DEFAULT_DAYS, self::MAX_DAYS), $number($section->text('log_mb'), self::DEFAULT_MEGABYTES, self::MAX_MEGABYTES));
	}

	/** Whether a client address may use the API under the saved list (an empty list allows every address). */
	public function allows(string $client): bool {
		return $this->networks === [] || RestApiNetworks::contains($this->networks, $client);
	}

	/** @return array{allowednetworks:string,log_level:string,log_days:int,log_mb:int} */
	public function view(): array {
		return ['allowednetworks' => implode(' ', $this->networks), 'log_level' => $this->logLevel, 'log_days' => $this->logDays, 'log_mb' => $this->logMegabytes];
	}

	/** @return array<string,mixed> */
	public static function draft(DOMDocument $document): array {
		$view = self::read($document)->view();
		return ['revision' => hash('sha256', json_encode($view, JSON_THROW_ON_ERROR))] + $view;
	}

	/**
	 * Validate every value, then write only the four elements this page owns.
	 * @param array<string,mixed> $fields allowednetworks, log_level, log_days, log_mb
	 * @param string|null $client the caller's address: a non-empty list that excludes it is refused
	 * @return array<string,mixed>
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields, ?string $client = null): array {
		if (!hash_equals(self::draft($document)['revision'], $revision)) {
			throw new DomainException('The REST API settings changed. Refresh before saving.');
		}
		$entries = RestApiNetworks::split((string)$fields['allowednetworks']);
		if (count($entries) > RestApiNetworks::MAX_ENTRIES) {
			throw new InvalidField('allowednetworks', 'List at most ' . RestApiNetworks::MAX_ENTRIES . ' addresses or networks.');
		}
		foreach ($entries as $entry) {
			if (!RestApiNetworks::valid($entry)) {
				throw new InvalidField('allowednetworks', '"' . substr(preg_replace('/[^\x21-\x7e]/', '?', $entry) ?? '', 0, 64) . '" is not a valid address or network.');
			}
		}
		if (!in_array($fields['log_level'], self::LEVELS, true)) {
			throw new InvalidField('log_level', 'Choose what to log.');
		}
		if ($fields['log_days'] < 1 || $fields['log_days'] > self::MAX_DAYS) {
			throw new InvalidField('log_days', 'Keep the log for 1 to ' . self::MAX_DAYS . ' days.');
		}
		if ($fields['log_mb'] < 1 || $fields['log_mb'] > self::MAX_MEGABYTES) {
			throw new InvalidField('log_mb', 'The log size limit must be from 1 to ' . self::MAX_MEGABYTES . ' MB.');
		}
		if ($client !== null && $entries !== [] && !RestApiNetworks::contains($entries, $client)) {
			throw new InvalidField('allowednetworks', self::ERROR_LOCKOUT);
		}
		$section = ConfigSection::find($document, 'restapi');
		if (!$section->exists()) {
			throw new DomainException('The REST API configuration section is missing.');
		}
		$section->set('allowednetworks', implode(' ', $entries));
		$section->set('log_level', $fields['log_level']);
		$section->set('log_days', (string)$fields['log_days']);
		$section->set('log_mb', (string)$fields['log_mb']);
		return self::draft($document);
	}
}
