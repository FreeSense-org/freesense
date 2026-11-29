<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The 1.2 "associated filter rule" of a port forward: an ordinary pass on the forward's interface for the translated address and
 * ports. A linked rule follows later changes of the forward and goes with it; an unassociated one is created once.
 */
final class AssociatedRule {
	/** The match of the rule, from the forward's fields. */
	public static function record(DOMDocument $doc, PortForward $forward): array {
		if ($forward->noRedirect) {
			throw new InvalidField('filter', 'A no redirect exception has no filter rule.');
		}
		$protocol = $forward->protocol;
		if (in_array($protocol, ['sctp', 'ipencap', 'ipv6'], true)) {
			throw new InvalidField('filter', 'Filter rules do not offer this protocol. Choose another association.');
		}
		$rule = ['enabled' => $forward->enabled, 'action' => 'pass', 'source' => $forward->sourceAddress(), 'destination' => $forward->target];
		if ($forward->interface !== null) {
			$rule['interface'] = $forward->interface;
		} else {
			$rule['interface'] = 'wan';
		}
		if ($forward->family === NatSelector::INET6) {
			$rule['family'] = 'inet6';
		}
		if ($protocol !== 'any') {
			$rule['protocol'] = $protocol;
		}
		if ($forward->sourceNot) {
			$rule['source_not'] = true;
		}
		$fields = $forward->fields();
		$rule += array_intersect_key($fields, array_flip(['source_port', 'source_port_end', 'source_port_alias']));
		if ($forward->hasPorts()) {
			if ($forward->targetPortAlias !== null) {
				if ($forward->targetPortAlias === $forward->publicPortAlias) {
					$rule['destination_port_alias'] = $forward->targetPortAlias;
				} else {
					$sets = AliasCatalog::Ports->forRules($doc, [['source' => 'any', 'destination' => 'any',
						'protocol' => $protocol, 'destination_port_alias' => $forward->targetPortAlias]]);
					$rule['destination_port'] = array_first($sets[$forward->targetPortAlias])[0][0];
				}
			} elseif ($forward->publicPortAlias !== null) {
				if ($forward->targetFirst === null) {
					$rule['destination_port_alias'] = $forward->publicPortAlias;
				} else {
					$rule['destination_port'] = $forward->targetFirst;
				}
			} else {
				$rule['destination_port'] = $forward->targetFirst;
				if ($forward->targetEnd() !== $forward->targetFirst) {
					$rule['destination_port_end'] = $forward->targetEnd();
				}
			}
		}
		$text = substr(trim('NAT ' . ($forward->description ?? '')), 0, 255);
		while (preg_match('//u', $text) !== 1) {
			$text = substr($text, 0, -1);
		}
		$rule['description'] = $text;
		return $rule;
	}

	/** Create the pass at the end of the list and return its ID. */
	public static function create(ConfigurationStore $store, DOMDocument $doc, PortForward $forward): string {
		$record = self::record($doc, $forward);
		return self::edit($store, $doc, static fn(array $rules): array => [...$rules, $record], static fn(array $saved): string => end($saved)['id']);
	}

	/** Rewrite the match of the linked rule, keeping the options an operator set on it; create it again when it was deleted. */
	public static function update(ConfigurationStore $store, DOMDocument $doc, PortForward $forward, string $id): string {
		$record = self::record($doc, $forward);
		$match = ['source', 'destination', 'interface', 'family', 'protocol', 'source_not', 'destination_not', 'source_port', 'source_port_end',
			'source_port_alias', 'destination_port', 'destination_port_end', 'destination_port_alias'];
		$found = false;
		$new = self::edit($store, $doc, static function (array $rules) use ($record, $id, $match, &$found): array {
			foreach ($rules as $index => $rule) {
				if ($rule['id'] === $id) {
					$found = true;
					$rules[$index] = ['id' => $id] + array_diff_key($record, ['description' => true]) + array_diff_key($rule, array_flip($match));
					$rules[$index]['enabled'] = $record['enabled'];
					return $rules;
				}
			}
			return [...$rules, $record];
		}, static function (array $saved) use (&$found, $id): string {
			return $found ? $id : end($saved)['id'];
		});
		return $new;
	}

	/** @param list<string> $ids */
	public static function remove(ConfigurationStore $store, DOMDocument $doc, array $ids): void {
		if ($ids === []) {
			return;
		}
		self::edit($store, $doc, static fn(array $rules): array => array_values(array_filter($rules,
			static fn(array $rule): bool => !in_array($rule['id'], $ids, true))), static fn(): string => '');
	}

	private static function edit(ConfigurationStore $store, DOMDocument $doc, callable $change, callable $result): string {
		try {
			return $result(StoredPolicy::editDocument($store, $doc, $change));
		} catch (InvalidField $error) {
			throw new InvalidField('filter', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('filter', 'The associated filter rule cannot be saved: ' . $error->getMessage());
		}
	}
}
