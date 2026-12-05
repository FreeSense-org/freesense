<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\EasyRule;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/** EasyRule from the firewall log: block a source address or pass one kind of traffic, saved as a draft to apply. */
enum EasyRuleForm: string implements SystemCommand {
	case Block = 'easyRuleBlock';
	case Pass = 'easyRulePass';

	public function path(): string {
		return '/api/v1/firewall/easyrule/' . ($this === self::Block ? 'block' : 'pass');
	}

	public function permission(): ApiPermission {
		return ApiPermission::EasyRule;
	}

	public function schema(?DOMDocument $document = null): array {
		$address = static fn(string $label): array => ['type' => 'string', 'required' => true, 'maxBytes' => 64, 'label' => $label];
		$fields = ['interface' => ['type' => 'string', 'required' => true, 'maxBytes' => 38, 'label' => 'Interface']];
		if ($this === self::Block) {
			$fields['host'] = $address('Source address');
			$confirmation = 'Block this source on this interface? The block is saved as a rule on top of the policy and takes effect when the changes are applied.';
		} else {
			$fields += ['protocol' => ['type' => 'enum', 'required' => true, 'label' => 'Protocol', 'choices' => EasyRule::PROTOCOLS],
				'source' => $address('Source'), 'destination' => $address('Destination'),
				'destination_port' => ['type' => 'integer', 'required' => false, 'min' => 1, 'max' => 65535, 'label' => 'Destination port']];
			$confirmation = 'Pass this traffic? The rule is saved at the end of the policy and takes effect when the changes are applied.';
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields, 'confirmation' => $confirmation];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($store, $values, $authorize): array {
				$authorize($document);
				return $this === self::Block
					? EasyRule::block($store, $document, $values['host'], $values['interface'], time())
					: EasyRule::pass($store, $document, $values['interface'], $values['protocol'], $values['source'], $values['destination'],
						$values['destination_port'] ?? null);
			});
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the EasyRule request.');
		}
	}
}
