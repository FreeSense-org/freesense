<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\Pfctl;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;
use RuntimeException;

/**
 * Diagnostics > States: end the states of one address or network, or of one source and destination pair (the pinned page's
 * "Kill states" for the filtered address and the kill icon of a row). Literal addresses only; nothing else is ever killed.
 */
final readonly class KillStatesForm implements SystemCommand {
	public const string OPERATION = 'killStates';
	public const string PATH = '/api/v1/diagnostics/states/kill';
	public const string CONFIRMATION = 'End the matching states? Open connections that use them are interrupted.';

	public function __construct(private Pfctl $pfctl = new Pfctl()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::KillStates; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'confirmation' => self::CONFIRMATION,
			'fields' => [
				'source' => ['type' => 'string', 'format' => 'ipHostOrNetwork', 'maxBytes' => 49, 'required' => true, 'label' => 'Source or address'],
				'destination' => ['type' => 'string', 'format' => 'ipHostOrNetwork', 'maxBytes' => 49, 'required' => false, 'label' => 'Destination'],
			]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		$destination = ($values['destination'] ?? '') === '' ? null : $values['destination'];
		try {
			$this->pfctl->killStates($values['source'], $destination);
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['source' => $error->getMessage()]);
		} catch (RuntimeException) {
			throw new FormError(503, 'states_unavailable', 'The states could not be ended.');
		}
		return ['message' => 'The matching states were ended.'];
	}
}
