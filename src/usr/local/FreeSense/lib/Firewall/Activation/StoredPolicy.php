<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Own the ordered LAN rules in config.xml's firewall section. */
namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\PortAliasBindings;
use FreeSense\Firewall\BroadcastLinks;
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\GroupLinks;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleDescription;
use FreeSense\Firewall\RuleOptions;
use FreeSense\Firewall\RuleSeparators;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Shaper\RuleShaping;
use FreeSense\Firewall\Shaper\ShaperReferences;
use DOMDocument;
use DOMElement;
use DOMNode;
use DomainException;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Nat\Nat64;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;
use RuntimeException;

final readonly class StoredPolicy {
	public function __construct(private ConfigurationStore $store) {}

	public function read(): array {
		return self::fromDocument($this->store->document());
	}

	/** Use the same validated configuration document for policy and assignment lookup. */
	public static function fromDocument(DOMDocument $document): array {
		return self::snapshot(self::readSection(self::section($document)), ...self::contexts($document));
	}

	private static function contexts(DOMDocument $doc): array {
		try {
			$assigned = InterfaceBinding::selectableBindings($doc);
		} catch (InvalidArgumentException) {
			$assigned = [];
		}
		return [MulticastLinks::editContext($doc, $assigned), IngressLinks::editContext($doc, $assigned), GroupLinks::editContext($doc)];
	}

	/** Retain the validated enabled rules in order for this configuration generation's compiler. */
	public static function forCompilation(DOMDocument $document): array {
		$enabled = [];
		$records = self::readSection(self::section($document), $enabled);
		[$local, $ingress, $groups] = self::contexts($document);
		$policy = self::snapshot($records, $local, $ingress, $groups);
		// Interface networks and addresses become native PF selectors of the device the role is assigned to now.
		$compiled = self::enabledRules($records);
		$resolved = Nat64::resolve($document, InterfaceSelectors::resolve($document, $compiled));
		if ($resolved !== $compiled) {
			$enabled = PolicyPreview::parseRules($resolved);
		}
		return [$policy['revision'], $resolved, $enabled, $ingress];
	}

	/** Retain a rule by ID, omit it to delete it, or omit its ID to create a new rule. */
	public function replace(string $expectedRevision, array $rules, ?callable $authorize = null,
		?callable $prepare = null, ?callable $revisionFor = null): array {
		if (!preg_match('/\A[a-f0-9]{64}\z/', $expectedRevision)) {
			throw new InvalidArgumentException('Expected a firewall revision of 64 lowercase hex digits.');
		}
		$store = $this->store;
		$this->store->update(static function (string $xml) use ($store, $expectedRevision, $rules, $authorize, $prepare, $revisionFor, &$committed): string {
			$document = ConfigurationDocument::parse($xml);
			if ($authorize !== null) {
				$authorize($document);
			}
			$section = self::section($document);
			[$context, $ingress, $groups] = self::contexts($document);
			$current = self::snapshot(self::readSection($section), $context, $ingress, $groups);
			if (($revisionFor === null ? $current['revision'] : $revisionFor($current['revision'])) !== $expectedRevision) {
				throw new DomainException('Firewall policy revision conflict.');
			}
			if ($prepare !== null) {
				$rules = $prepare($current['rules'], $rules);
			}
			$committed = self::commit($store, $document, $section, $current, $rules);
			if ($committed === $current) {
				return $xml;
			}
			$saved = $document->saveXML();
			if ($saved === false) {
				throw new RuntimeException('Could not serialize the firewall configuration.');
			}
			return $saved;
		});
		return $committed;
	}

	/**
	 * Change the rules inside a caller's configuration transaction (an associated NAT rule is saved together with its forward):
	 * `$edit` receives the saved rules and returns the new list, validated and written like replace().
	 * @param callable(list<array>):list<array> $edit
	 * @return list<array> the saved rules
	 */
	public static function editDocument(ConfigurationStore $store, DOMDocument $document, callable $edit): array {
		$section = self::section($document);
		[$context, $ingress, $groups] = self::contexts($document);
		$current = self::snapshot(self::readSection($section), $context, $ingress, $groups);
		$rules = $edit($current['rules']);
		return $rules === $current['rules'] ? $rules : self::commit($store, $document, $section, $current, $rules)['rules'];
	}

	/** Validate the new list against the document and replace the firewall section when it differs. */
	private static function commit(ConfigurationStore $store, DOMDocument $document, ?DOMElement $section, array $current, array $rules): array {
		[$context, $ingress, $groups] = self::contexts($document);
		$existing = array_column($current['rules'], null, 'id');
		$committed = self::snapshot(self::normalize($rules, $existing), $context, $ingress, $groups);
		// Disabled rules must still identify a valid alias when the operator saves them.
		AliasCatalog::Addresses->validateRules($document, $committed['rules']);
		if (PortAliasBindings::required($committed['rules'])) {
			AliasCatalog::Ports->validateRules($document, $committed['rules']);
		}
		GroupLinks::validateReferences($committed['rules'], $groups);
		Schedules::requireReferences($document, $committed['rules']);
		ShaperReferences::requireValid($document, $committed['rules'], $existing);
		GatewayRuleRoutes::validateSaved($store,$document,$committed['rules'],$existing);
		foreach ($committed['rules'] as $row) {
			if (($row['traffic'] ?? null) === 'floating' && array_diff($row['interfaces'], array_keys($ingress), array_keys($groups))) {
				throw new InvalidArgumentException('Choose assigned interfaces and existing groups for each floating rule.');
			}
		}
		$enabled = self::enabledRules($committed['rules']);
		GroupLinks::fromDocument($document, $enabled);
		MulticastLinks::fromDocument($document, $enabled);
		BroadcastLinks::fromDocument($document, $enabled);
		IngressLinks::fromContext($ingress, $enabled, allowLease: true);
		if ($committed === $current) {
			return $committed;
		}
		$replacement = $document->createElement('firewall');
		foreach ($committed['rules'] as $record) {
			$node = $document->createElement('rule');
			foreach ($record as $name => $value) {
				$text = is_bool($value) ? ($value ? 'true' : 'false') : match ($name) {
					'icmp_types', 'interfaces' => implode(',', $value),
					default => (string)$value,
				};
				$node->setAttribute($name, $text);
			}
			$replacement->appendChild($node);
		}
		if ($section === null) {
			$document->documentElement->appendChild($replacement);
		} else {
			$document->documentElement->replaceChild($replacement, $section);
		}
		RuleSeparators::follow($document, $current['rules'], $committed['rules']);
		return $committed;
	}

	/** Project validated snapshot records into the preview format, preserving their order. */
	public static function enabledRules(array $rules): array {
		$result = [];
		foreach ($rules as $rule) {
			if ($rule['enabled']) {
				unset($rule['enabled']);
				if (!isset($rule['description'])) { unset($rule['id']); }
				$result[] = $rule;
			}
		}
		return $result;
	}

	private static function section(DOMDocument $document): ?DOMElement {
		$section = null;
		foreach ($document->documentElement->childNodes as $child) {
			if (!$child instanceof DOMElement || $child->localName !== 'firewall') {
				continue;
			}
			if ($section !== null || $child->namespaceURI !== null || $child->hasAttributes()) {
				throw new InvalidArgumentException('Expected a single unqualified firewall section without attributes.');
			}
			$section = $child;
		}
		return $section;
	}

	private static function whitespace(DOMNode $node): bool {
		return $node->nodeType === XML_TEXT_NODE && trim($node->nodeValue, " \t\r\n") === '';
	}

	private static function readSection(?DOMElement $section, ?array &$enabledRules = null): array {
		$records = [];
		foreach ($section?->childNodes ?? [] as $node) {
			if (self::whitespace($node)) {
				continue;
			}
			if (!$node instanceof DOMElement || $node->tagName !== 'rule' || $node->namespaceURI !== null) {
				throw new InvalidArgumentException('Expected only rule elements in the firewall section.');
			}
			foreach ($node->childNodes as $child) {
				if (!self::whitespace($child)) {
					throw new InvalidArgumentException('Stored firewall rule fields must be attributes.');
				}
			}
			$record = [];
			foreach ($node->attributes as $attribute) {
				$record[$attribute->nodeName] = $attribute->value;
			}
			foreach (['enabled', 'log', 'quick', 'nottagged', 'source_not', 'destination_not', 'wizard', ...RuleOptions::FLAGS] as $flag) {
				if (array_key_exists($flag, $record)) {
					$record[$flag] = match ($record[$flag]) {
						'true' => true, 'false' => false, default => null,
					};
				}
			}
			$records[] = $record;
			if (count($records) > PolicyPreview::MAX_RULES) {
				throw new InvalidArgumentException('The firewall policy exceeds the rule limit.');
			}
		}
		return self::normalize($records, null, $enabledRules);
	}

	/** A null ID set denotes persisted records, where every rule already has an ID. */
	private static function normalize(array $rules, ?array $existing, ?array &$enabledRules = null): array {
		PolicyPreview::validateList($rules);
		$records = [];
		$seen = [];
		foreach ($rules as $index => $rule) {
			$number = $index + 1;
			if (!is_array($rule) || !is_bool($rule['enabled'] ?? null)) {
				throw new InvalidArgumentException("Rule $number enabled must be true or false.");
			}
			$enabled = $rule['enabled'];
			if (array_key_exists('id', $rule) || $existing === null) {
				$id = $rule['id'] ?? null;
				if (!is_string($id) || !preg_match('/\A[a-f0-9]{32}\z/', $id)
					|| ($existing !== null && !isset($existing[$id]))) {
					throw new InvalidArgumentException("Rule $number id must identify an existing firewall rule.");
				}
			} else {
				do {
					$id = bin2hex(random_bytes(16));
				} while (isset($existing[$id]) || isset($seen[$id]));
			}
			if (isset($seen[$id])) {
				throw new InvalidArgumentException("Rule $number repeats a firewall rule id.");
			}
			$previous = $existing[$id] ?? [];
			if (!isset($previous['traffic']) && isset($previous['interface'])
				&& ($rule['traffic'] ?? 'transit') === 'transit' && !array_key_exists('interface', $rule)) {
				$rule['interface'] = $previous['interface'];
			}
			if (!array_key_exists('gateway_group',$rule) && !array_key_exists('gateway',$rule) && !array_key_exists('gateway_unavailable',$rule)) {
				$rule += array_intersect_key($previous,['gateway_group'=>true,'gateway'=>true,'gateway_unavailable'=>true]);
			}
			// A client that does not know schedules must not turn a scheduled rule into an always active one.
			if (!array_key_exists('sched', $rule) && isset($previous['sched'])) {
				$rule['sched'] = $previous['sched'];
			}
			// Nor may it drop queues and limiters it does not know; an empty value removes one.
			$rule += array_intersect_key($previous, array_flip([...RuleShaping::FIELDS, 'wizard']));
			unset($rule['id'], $rule['enabled']);
			$validated = PolicyRule::fromRecord($rule, $number, $existing === null, $id);
			if ($enabled && $enabledRules !== null) {
				array_push($enabledRules, ...$validated->expand());
			}
			$seen[$id] = true;
			$records[] = ['id' => $id, 'enabled' => $enabled] + $validated->record();
		}
		return $records;
	}

	private static function snapshot(array $records, array $context, array $ingress, array $groups): array {
		$canonical = json_encode($records, JSON_THROW_ON_ERROR);
		if ($groups !== []) {
			$canonical .= "\ninterface-groups\n" . json_encode($groups, JSON_THROW_ON_ERROR);
		}
		if ($context !== []) {
			ksort($context, SORT_STRING);
			$canonical .= "\ninternal-links\n" . json_encode($context, JSON_THROW_ON_ERROR);
		}
		// A directly connected internal role is already bound by the historical revision.
		foreach ($ingress as $role => $link) {
			// The DHCP marker is a draft capability. The candidate independently binds its live return path.
			unset($ingress[$role]['lease4']);
			if (($context[$role]['device'] ?? null) === $link['device'] && $link['inet'] === null && $link['inet6'] === null) {
				unset($ingress[$role]);
			}
		}
		if ($ingress !== []) {
			ksort($ingress, SORT_STRING);
			$canonical .= "\nassigned-ingress\n" . json_encode($ingress, JSON_THROW_ON_ERROR);
		}
		$trackers = RuleDescription::trackers($records);
		return ['revision' => hash('sha256', "freesense-lan-policy-v1\n" . $canonical), 'rules' => $records]
			+ ($trackers ? ['trackers' => $trackers] : []);
	}
}
