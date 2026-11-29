<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Firewall\Nat\OutboundMapping;
use FreeSense\Firewall\Nat\OneToOneMapping;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Port forwards, 1:1 and outbound NAT. A 2.0 port forward always permits the traffic it translates, so a forward is only
 * enabled when 1.2 permitted exactly that traffic too. NPt has no 2.0 counterpart.
 */
final class NatConverter implements SectionConverter {
	/**
	 * Everything an associated rule may carry and still be what a forward permits by itself. Any other element (a tag
	 * condition, a gateway, a schedule, something unknown) narrows or changes the 1.2 pass, so the forward stays off.
	 */
	private const array PLAIN_PASS = ['id', 'tracker', 'type', 'ipprotocol', 'interface', 'descr', 'created', 'updated', 'protocol', 'source',
		'destination', 'associated-rule-id', 'log', 'label', 'labels', 'category', 'force_category', 'statetype', 'floating', 'quick', 'direction'];
	private const array PLAIN_ENDPOINT = ['any', 'address', 'port', 'not'];

	public function sections(): array {
		return ['nat', 'port_forwards', 'one_to_one'];
	}

	public function convert(ImportContext $context): void {
		foreach (['port_forwards', 'one_to_one'] as $foreign) {
			if ($context->section($foreign) !== null) {
				$context->unsupported("The section \"$foreign\" is not part of a 1.2 configuration and is not imported.");
			}
		}
		foreach ($context->section('nat') === null ? [] : ImportContext::children($context->section('nat')) as $child) {
			if ($child->tagName === 'separator') {
				$context->note('NAT separators are not carried over.');
			} elseif (!in_array($child->tagName, ['rule', 'onetoone', 'outbound', 'npt'], true) && ImportContext::populated($child)) {
				$context->unsupported("The NAT setting \"{$child->tagName}\" is not imported.");
			}
		}
		// Outbound first: it owns the `nat` section that every compile reads.
		$this->outbound($context);
		$this->forwards($context);
		$this->oneToOne($context);
		foreach ($context->entries('nat/npt') as $mapping) {
			$name = ImportContext::plain(ImportContext::text($mapping, 'descr'), 80);
			ImportContext::has($mapping, 'disabled') ? $context->note('Disabled NPt mappings are not carried over.')
				: $context->unsupported('NPt (IPv6 prefix translation) mapping' . ($name === '' ? '' : " \"$name\"") . ' is not available in 2.0.');
		}
	}

	private function outbound(ImportContext $context): void {
		$source = $context->section('nat/outbound');
		$mode = match (ImportContext::text($source, 'mode')) {
			'', 'automatic' => 'automatic', 'hybrid' => 'hybrid', 'advanced', 'manual' => 'manual', 'disabled' => 'disabled',
			default => null,
		};
		if ($mode === null) {
			$context->unsupported('The outbound NAT mode is unknown; outbound NAT is left disabled.');
			$mode = 'disabled';
		}
		$outbound = $context->element($context->targetSection('nat'), 'outbound');
		$modeNode = $context->element($outbound, 'mode', $mode);
		$error = $context->compileError();
		if ($error !== null) {
			$modeNode->textContent = 'disabled';
			$context->unsupported("Outbound NAT mode \"$mode\" cannot be applied: $error");
		}
		$inactive = $mode === 'automatic' || $mode === 'disabled';
		foreach ($context->entries('nat/outbound/rule') as $index => $rule) {
			$name = ImportContext::plain(ImportContext::text($rule, 'descr'), 80);
			$label = 'Outbound NAT mapping ' . ($index + 1) . ($name === '' ? '' : " \"$name\"");
			$disabled = ImportContext::has($rule, 'disabled');
			$error = $this->mapping($context, $outbound, $rule, $index);
			if ($error !== null) {
				$text = "$label is not imported: " . rtrim($error, '.') . '.';
				if ($disabled || $inactive) {
					$context->lost(ImportContext::INACTIVE, "Inactive: $text");
				} elseif (ImportContext::has($rule, 'nonat')) {
					$context->lost(ImportContext::EXCEPTION, "$text Without this exception other mappings would translate its traffic.");
				} else {
					$context->unsupported($text);
				}
			}
		}
	}

	private function mapping(ImportContext $context, DOMElement $outbound, DOMElement $rule, int $index): ?string {
		$known = ['source', 'destination', 'sourceport', 'dstport', 'target', 'targetip', 'targetip_subnet', 'target_subnet', 'natport', 'staticnatport',
			'nonat', 'poolopts', 'source_hash_key', 'interface', 'protocol', 'ipprotocol', 'disabled', 'descr', 'created', 'updated', 'id', 'labels', 'category', 'force_category'];
		foreach (ImportContext::children($rule) as $child) {
			if (!in_array($child->tagName, $known, true) && ImportContext::populated($child)) {
				return "the option \"{$child->tagName}\" is not supported";
			}
		}
		if (ImportContext::has($rule, 'eimnat')) {
			return 'endpoint-independent NAT is not supported';
		}
		if (ImportContext::text($rule, 'ipprotocol') === 'inet6') {
			return 'IPv6 outbound NAT is not supported';
		}
		$nonat = ImportContext::has($rule, 'nonat');
		if (!$nonat) {
			if (ImportContext::text($rule, 'target') !== '' || ImportContext::text($rule, 'targetip') !== '') {
				return 'translation to anything but the interface address is not supported';
			}
			if (ImportContext::text($rule, 'natport') !== '') {
				return 'a fixed translated port is not supported';
			}
		}
		$record = ['id' => self::id('outbound', $index), 'enabled' => !ImportContext::has($rule, 'disabled'),
			'action' => $nonat ? 'no_nat' : 'nat', 'protocol' => ImportContext::text($rule, 'protocol') ?: 'any'];
		if (!in_array($record['protocol'], OutboundMapping::PROTOCOLS, true)) {
			return "the protocol \"{$record['protocol']}\" is not supported";
		}
		foreach (['source' => 'sourceport', 'destination' => 'dstport'] as $side => $portField) {
			$element = ImportContext::children($rule, $side)[0] ?? null;
			if (ImportContext::has($element, 'not')) {
				return "an inverted $side is not supported";
			}
			$value = ImportContext::text($element, 'network') ?: ImportContext::text($element, 'address');
			if (ImportContext::has($element, 'any') || $value === 'any') {
				$record[$side] = 'any';
			} elseif (($context->aliases[$value] ?? null) === 'address') {
				$record[$side] = '@' . $value;
			} else {
				$literal = AliasConverter::address($value);
				if ($literal === null) {
					return "the $side \"$value\" is not supported";
				}
				$record[$side] = $literal;
			}
			$ports = $this->ports($context, ImportContext::text($rule, $portField), $side);
			if ($ports === null) {
				return "the $side port is not supported";
			}
			$record += $ports;
		}
		if (ImportContext::has($rule, 'staticnatport') && !$nonat) {
			$record['static_port'] = true;
		}
		$interface = ImportContext::text($rule, 'interface');
		if ($interface !== '' && $interface !== 'wan') {
			$record['interface'] = $interface;
		}
		$description = ImportContext::plain(ImportContext::text($rule, 'descr'), 64);
		if ($description !== '') {
			$record['description'] = $description;
		}
		try {
			$record = OutboundMapping::fromFields($record)->fields;
		} catch (InvalidArgumentException | InvalidField $error) {
			return $error->getMessage();
		}
		return $this->add($context, $outbound, 'mapping', $record);
	}

	/** Numeric or alias port selectors, `$side . '_port'`; null when they cannot be expressed. */
	private function ports(ImportContext $context, string $port, string $side): ?array {
		if ($port === '') {
			return [];
		}
		if (($context->aliases[$port] ?? null) === 'port') {
			return [$side . '_port_alias' => $port];
		}
		if (preg_match('/\A([0-9]{1,5})(?:[-:]([0-9]{1,5}))?\z/', $port, $match) !== 1) {
			return null;
		}
		$first = (int)$match[1];
		$last = (int)($match[2] ?? $match[1]);
		return [$side . '_port' => $first] + ($last === $first ? [] : [$side . '_port_end' => $last]);
	}

	private function forwards(ImportContext $context): void {
		$section = null;
		foreach ($context->entries('nat/rule') as $index => $rule) {
			$name = ImportContext::plain(ImportContext::text($rule, 'descr'), 80);
			$label = 'Port forward ' . ($index + 1) . ($name === '' ? '' : " \"$name\"");
			$disabled = ImportContext::has($rule, 'disabled');
			try {
				$record = $this->forward($context, $rule, $index);
				$permit = $this->permitted($context, $rule);
				if (!$disabled && $permit !== null) {
					$record['enabled'] = false;
				}
				$record = PortForward::fromFields($record)->fields();
				$section ??= $context->targetSection('port_forwards');
				$error = $this->add($context, $section, 'forward', $record);
				if ($error !== null && $record['enabled']) {
					// Keep the settings, switched off, when only the enabled form cannot be applied.
					$permit = $error;
					$error = $this->add($context, $section, 'forward', ['enabled' => false] + $record);
				}
				if ($error !== null) {
					throw new InvalidArgumentException($error);
				}
				if (!$disabled && $permit !== null) {
					$context->unsupported("$label is imported DISABLED: " . rtrim($permit, '.') . '.');
				} else {
					$context->note('Port forwards permit their traffic after your interface rules: a block rule on the WAN now also stops forwarded traffic.');
				}
			} catch (InvalidArgumentException | InvalidField $error) {
				$text = "$label is not imported: " . rtrim($error->getMessage(), '.') . '.';
				if ($disabled) {
					$context->note("Disabled: $text");
				} elseif (ImportContext::has($rule, 'nordr')) {
					$context->lost(ImportContext::EXCEPTION, "$text Without this exception other forwards would catch its traffic.");
				} else {
					$context->unsupported($text);
				}
			}
		}
		if ($section !== null && ImportContext::children($section) === []) {
			$section->remove();
		}
	}

	private function forward(ImportContext $context, DOMElement $rule, int $index): array {
		$known = ['source', 'destination', 'ipprotocol', 'protocol', 'target', 'local-port', 'interface', 'descr', 'associated-rule-id',
			'disabled', 'natreflection', 'created', 'updated', 'id', 'tracker', 'labels', 'category', 'force_category'];
		foreach (ImportContext::children($rule) as $child) {
			if (!in_array($child->tagName, $known, true) && (ImportContext::populated($child) || $child->tagName === 'nordr')) {
				throw new InvalidArgumentException($child->tagName === 'nordr' ? 'it is a "no redirect" exception' : "the option \"{$child->tagName}\" is not supported");
			}
		}
		if (ImportContext::text($rule, 'ipprotocol') === 'inet6') {
			throw new InvalidArgumentException('IPv6 port forwards are not supported');
		}
		if (!in_array(ImportContext::text($rule, 'interface') ?: 'wan', ['wan'], true)) {
			throw new InvalidArgumentException('only forwards on the WAN are supported');
		}
		if (ImportContext::text($rule, 'natreflection') !== ''
			&& !(ImportContext::text($rule, 'natreflection') === 'disable' && ImportContext::has($context->section('system'), 'disablenatreflection'))) {
			throw new InvalidArgumentException('a NAT reflection setting of its own is not supported');
		}
		$destination = ImportContext::children($rule, 'destination')[0] ?? null;
		$wanAddress = ImportContext::text($context->section('interfaces/wan'), 'ipaddr');
		if (ImportContext::has($destination, 'not') || (ImportContext::text($destination, 'network') !== 'wanip'
			&& (ImportContext::text($destination, 'address') === '' || ImportContext::text($destination, 'address') !== $wanAddress))) {
			throw new InvalidArgumentException('only the WAN address can be forwarded (other destinations and virtual IPs are not supported)');
		}
		$record = ['id' => self::id('forward', $index), 'enabled' => !ImportContext::has($rule, 'disabled'),
			'protocol' => ImportContext::text($rule, 'protocol')];
		$public = $this->ports($context, ImportContext::text($destination, 'port'), 'public');
		if ($public === null || $public === []) {
			throw new InvalidArgumentException('it needs a numeric destination port, range or port alias');
		}
		$record += $public;
		$record['target'] = ImportContext::text($rule, 'target');
		$local = ImportContext::text($rule, 'local-port');
		if (isset($public['public_port_alias'])) {
			if ($local !== '' && $local !== $public['public_port_alias']) {
				$record['target_port'] = ctype_digit($local) ? (int)$local : throw new InvalidArgumentException('the target port alias is not supported');
			}
		} else {
			$record['target_port'] = $local === '' ? $public['public_port'] : (ctype_digit($local) ? (int)$local
				: throw new InvalidArgumentException('a named or aliased target port is not supported'));
		}
		$source = ImportContext::children($rule, 'source')[0] ?? null;
		if (ImportContext::has($source, 'not')) {
			throw new InvalidArgumentException('an inverted source is not supported');
		}
		if (!ImportContext::has($source, 'any')) {
			$address = ImportContext::text($source, 'address');
			$record['source'] = ($context->aliases[$address] ?? null) === 'address' ? '@' . $address : (AliasConverter::address($address)
				?? throw new InvalidArgumentException('the source must be an address, network or address alias'));
		}
		$ports = $this->ports($context, ImportContext::text($source, 'port'), 'source');
		if ($ports === null) {
			throw new InvalidArgumentException('the source port is not supported');
		}
		return $record + $ports;
	}

	/** Null when 1.2 permitted the forwarded traffic itself, otherwise why an always-permitting forward would widen the policy. */
	private function permitted(ImportContext $context, DOMElement $forward): ?string {
		$id = ImportContext::text($forward, 'associated-rule-id');
		if ($id === 'pass') {
			return null;
		}
		$associated = $context->associated[$id] ?? null;
		if ($id === '' || $associated === null) {
			return 'no associated pass rule was imported, and a 2.0 port forward always permits its traffic';
		}
		$rule = $associated['rule'];
		$same = static fn(string $path): string => ImportContext::text($rule, $path);
		$mine = static fn(string $path): string => ImportContext::text($forward, $path);
		$port = ($mine('local-port') ?: $mine('destination/port'));
		$publicPort = $mine('destination/port');
		if (str_contains($publicPort, '-') && ctype_digit($port) && $mine('local-port') !== '') {
			[$first, $last] = explode('-', $publicPort, 2);
			$port = $port . '-' . ((int)$port + (int)$last - (int)$first);
		}
		if (!$associated['enabled'] || !in_array($same('type'), ['', 'pass'], true) || $same('interface') !== ($mine('interface') ?: 'wan')
			|| $same('protocol') !== $mine('protocol') || $same('destination/address') !== $mine('target') || $same('destination/port') !== $port
			|| ImportContext::has($rule, 'destination/not') || ImportContext::has($rule, 'source/not')
			|| ImportContext::has($rule, 'source/any') !== ImportContext::has($forward, 'source/any')
			|| $same('source/address') !== $mine('source/address') || $same('source/port') !== $mine('source/port')) {
			return 'its associated rule is disabled or no longer permits exactly the forwarded traffic, and a 2.0 port forward always permits it';
		}
		return $this->conditioned($rule) ? 'its associated rule has conditions a 2.0 port forward cannot repeat, and a 2.0 port forward always permits it' : null;
	}

	/** Whether the associated rule matches less than its addresses, protocol and ports say. */
	private function conditioned(DOMElement $rule): bool {
		foreach (ImportContext::children($rule) as $child) {
			if (!in_array($child->tagName, self::PLAIN_PASS, true) && ImportContext::populated($child)) {
				return true;
			}
		}
		foreach (['source', 'destination'] as $side) {
			foreach (ImportContext::children($rule, $side) as $element) {
				if (array_any(ImportContext::children($element), static fn(DOMElement $child): bool => !in_array($child->tagName, self::PLAIN_ENDPOINT, true))) {
					return true;
				}
			}
		}
		$floating = ImportContext::text($rule, 'floating') === 'yes';
		return !in_array(ImportContext::text($rule, 'ipprotocol'), ['', 'inet', 'inet46'], true)
			|| !in_array(ImportContext::text($rule, 'statetype'), ['', 'keep state'], true)
			|| ($floating && (!ImportContext::has($rule, 'quick') || ImportContext::text($rule, 'direction') === 'out'));
	}

	private function oneToOne(ImportContext $context): void {
		$section = null;
		foreach ($context->entries('nat/onetoone') as $index => $rule) {
			$name = ImportContext::plain(ImportContext::text($rule, 'descr'), 80);
			$label = '1:1 mapping ' . ($index + 1) . ($name === '' ? '' : " \"$name\"");
			$disabled = ImportContext::has($rule, 'disabled');
			try {
				$record = $this->binat($context, $rule, $index);
				$section ??= $context->targetSection('one_to_one');
				$error = $this->add($context, $section, 'mapping', $record);
				if ($error !== null && $record['enabled']) {
					$off = $this->add($context, $section, 'mapping', ['enabled' => false] + $record);
					if ($off === null) {
						$context->unsupported("$label is imported DISABLED: " . rtrim($error, '.') . '.');
						continue;
					}
				}
				if ($error !== null) {
					throw new InvalidArgumentException($error);
				}
			} catch (InvalidArgumentException | InvalidField $error) {
				$text = "$label is not imported: " . rtrim($error->getMessage(), '.') . '.';
				if ($disabled) {
					$context->note("Disabled: $text");
				} elseif (ImportContext::has($rule, 'nobinat')) {
					$context->lost(ImportContext::EXCEPTION, "$text Without this exception other mappings would translate its traffic.");
				} else {
					$context->unsupported($text);
				}
			}
		}
		if ($section !== null && ImportContext::children($section) === []) {
			$section->remove();
		}
	}

	private function binat(ImportContext $context, DOMElement $rule, int $index): array {
		$known = ['external', 'source', 'destination', 'interface', 'ipprotocol', 'descr', 'disabled', 'natreflection', 'created', 'updated', 'id'];
		foreach (ImportContext::children($rule) as $child) {
			if (!in_array($child->tagName, $known, true) && (ImportContext::populated($child) || $child->tagName === 'nobinat')) {
				throw new InvalidArgumentException($child->tagName === 'nobinat' ? 'it is a "no BINAT" exception' : "the option \"{$child->tagName}\" is not supported");
			}
		}
		if (ImportContext::text($rule, 'ipprotocol') === 'inet6' || (ImportContext::text($rule, 'interface') ?: 'wan') !== 'wan') {
			throw new InvalidArgumentException('only IPv4 mappings on the WAN are supported');
		}
		if (ImportContext::text($rule, 'natreflection') === 'enable') {
			throw new InvalidArgumentException('a NAT reflection setting of its own is not supported');
		}
		if (ImportContext::has($rule, 'source/not') || ImportContext::has($rule, 'destination/not')) {
			throw new InvalidArgumentException('inverted addresses are not supported');
		}
		$internal = AliasConverter::address(ImportContext::text($rule, 'source/address'))
			?? throw new InvalidArgumentException('the internal side must be an address or network');
		$destination = ImportContext::has($rule, 'destination/any') ? 'any' : (AliasConverter::address(ImportContext::text($rule, 'destination/address'))
			?? throw new InvalidArgumentException('the destination must be any, an address or a network'));
		$record = ['id' => self::id('one-to-one', $index), 'enabled' => !ImportContext::has($rule, 'disabled'),
			'external' => ImportContext::text($rule, 'external'), 'internal' => $internal, 'destination' => $destination];
		$description = ImportContext::plain(ImportContext::text($rule, 'descr'), 64);
		if ($description !== '') {
			$record['description'] = $description;
		}
		return OneToOneMapping::fromFields($record)->fields;
	}

	/** Append one entry if the document still compiles with it, otherwise return why not. */
	private function add(ImportContext $context, DOMElement $parent, string $name, array $record): ?string {
		$node = $context->element($parent, $name);
		foreach ($record as $key => $value) {
			$context->element($node, $key, is_bool($value) ? ($value ? 'true' : 'false') : (string)$value);
		}
		$error = $context->compileError();
		if ($error !== null) {
			$node->remove();
		}
		return $error;
	}

	private static function id(string $kind, int $index): string {
		return substr(hash('sha256', "freesense-import-1.2\0$kind\0$index"), 0, 32);
	}
}
