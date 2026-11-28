<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Diagnostics\StateReset;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\Validation\InvalidField;

/** Diagnostics > States > Reset States: a confirmed write that interrupts open connections. */
final readonly class ResetStatesForm implements SystemCommand {
	public const string PAGE = '/diagnostics/states/reset';
	public const string PATH = '/api/v1'.self::PAGE;
	public const string OPERATION = 'resetStates';
	public const string CONFIRMATION = 'Do you really want to reset the selected states? Open connections that use the reset entries are interrupted.';
	private const array LABELS = ['states'=>'state table','sources'=>'source tracking table'];

	public function __construct(private StateReset $reset = new StateReset()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::ResetStates; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','confirmation'=>self::CONFIRMATION,
			'fields'=>[
				'statetable'=>['type'=>'boolean','required'=>true,'label'=>'Firewall state table'],
				'sourcetracking'=>['type'=>'boolean','required'=>true,'label'=>'Source tracking table'],
				'confirm'=>['type'=>'boolean','required'=>true,'label'=>'Confirm the reset'],
			]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	/** The source tracking table is offered only while sticky connections are enabled, as on the pinned page. */
	public function draft(DOMDocument $document): array {
		return ['sourceTracking'=>GatewayLoadBalancing::draft($document)['sticky']];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if ($values['confirm'] !== true) throw new InvalidField('confirm','Confirm the reset before it runs.');
			$sticky = $store->withLockedDocument(function (DOMDocument $document) use ($authorize): bool {
				$authorize($document);
				return $this->draft($document)['sourceTracking'];
			});
			if ($values['sourcetracking'] && !$sticky) {
				throw new InvalidField('sourcetracking','The source tracking table can be reset only while sticky connections are enabled.');
			}
			$done = $this->reset->reset($values['statetable'],$values['sourcetracking']);
		} catch (InvalidField $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the reset options.');
		}
		$name = static fn(array $keys): string => implode(' and ',array_map(static fn(string $key): string => self::LABELS[$key],$keys));
		$failed = array_keys(array_filter($done,static fn(?bool $result): bool => $result === false));
		$flushed = array_keys(array_filter($done,static fn(?bool $result): bool => $result === true));
		if ($failed) {
			throw new FormError(503,'reset_failed','The '.$name($failed).' could not be flushed.'
				.($flushed ? ' The '.$name($flushed).' was flushed.' : ''));
		}
		return ['states'=>$done['states'] === true,'sources'=>$done['sources'] === true,
			'message'=>implode(' ',array_map(static fn(string $key): string => 'The '.self::LABELS[$key].' has been flushed successfully.',$flushed))];
	}
}
