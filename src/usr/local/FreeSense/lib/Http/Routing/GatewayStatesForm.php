<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Routing;

use Closure;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\Pfctl;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Network\Gateways\GatewayMonitor;
use InvalidArgumentException;
use RuntimeException;

/**
 * Status > Gateways and Gateway Groups: end the states that route through one gateway ("Kill states"), the cleanup after a
 * failover. Only the address of a configured gateway is accepted.
 */
final readonly class GatewayStatesForm implements SystemCommand {
	public const string OPERATION = 'killGatewayStates';
	public const string PATH = '/api/v1/status/gateways/states';

	/** @param ?Closure(DOMDocument, ConfigurationStore): list<string> $addresses the addresses of the configured gateways */
	public function __construct(private Pfctl $pfctl = new Pfctl(), private ?Closure $addresses = null) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::KillGatewayStates; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json',
			'confirmation' => 'End the states that use this gateway? Open connections through it are interrupted.',
			'fields' => ['gateway' => ['type' => 'string', 'format' => 'ipHostOrNetwork', 'maxBytes' => 49, 'required' => true, 'label' => 'Gateway']]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$known = $store->withLockedDocument(function (DOMDocument $document) use ($authorize, $store): array {
			$authorize($document);
			if ($this->addresses !== null) {
				return ($this->addresses)($document, $store);
			}
			return array_values(array_unique(array_column((new GatewayMonitor($store))->status($document)['gateways'], 'gateway')));
		});
		if (!in_array($values['gateway'], $known, true)) {
			throw new FormError(404, 'not_found', 'The gateway is unavailable. Refresh the page.');
		}
		try {
			$this->pfctl->killGatewayStates($values['gateway']);
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['gateway' => $error->getMessage()]);
		} catch (RuntimeException) {
			throw new FormError(503, 'states_unavailable', 'The states could not be ended.');
		}
		return ['message' => 'The states of the gateway were ended.'];
	}
}
