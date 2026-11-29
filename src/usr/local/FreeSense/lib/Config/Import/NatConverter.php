<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Firewall\Nat\ForwardSeparators;
use FreeSense\Firewall\Nat\NptMapping;
use FreeSense\Firewall\Nat\OneToOneMapping;
use FreeSense\Firewall\Nat\OutboundMapping;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * Port forwards, 1:1, outbound NAT and NPt. A forward whose 1.2 association was "pass" keeps permitting what it translates; every
 * other forward only translates, so the converted filter rules decide about its traffic exactly as in 1.2 (an associated rule stays
 * linked to its forward).
 */
final class NatConverter implements SectionConverter {
	private const array ENTRY_META = ['created', 'updated', 'id', 'tracker', 'labels', 'category', 'force_category'];
	private const array COLORS = ['bg-info' => 'info', 'bg-warning' => 'warning', 'bg-danger' => 'danger', 'bg-success' => 'success'];

	public function sections(): array {
		return ['nat', 'port_forwards', 'one_to_one', 'npt', 'forward_separators'];
	}

	public function convert(ImportContext $context): void {
		foreach (['port_forwards', 'one_to_one', 'npt', 'forward_separators'] as $foreign) {
			if ($context->section($foreign) !== null) {
				$context->unsupported("The section \"$foreign\" is not part of a 1.2 configuration and is not imported.");
			}
		}
		foreach ($context->section('nat') === null ? [] : ImportContext::children($context->section('nat')) as $child) {
			if (!in_array($child->tagName, ['rule', 'onetoone', 'outbound', 'npt', 'separator'], true) && ImportContext::populated($child)) {
				$context->unsupported("The NAT setting \"{$child->tagName}\" is not imported.");
			}
		}
		$this->reflectionDefault($context);
		if (ImportContext::has($context->section('system'), 'allow_nat64_prefix_override')) {
			$system = $context->targetSection('system');
			ImportContext::has($system, 'allow_nat64_prefix_override') || $context->element($system, 'allow_nat64_prefix_override', 'yes');
		}
		// Outbound first: it owns the `nat` section that every compile reads.
		$this->outbound($context);
		$this->forwards($context);
		$this->oneToOne($context);
		$this->npt($context);
	}

	/** Neither element meant NAT + Proxy in 1.2; 2.0 stays off without an element, so the choice is written out. */
	private function reflectionDefault(ImportContext $context): void {
		$source = $context->section('system');
		if ($source === null || ImportContext::has($source, 'disablenatreflection') || ImportContext::has($source, 'enablenatreflectionpurenat')
			|| $context->entries('nat/rule') === []) {
			return;
		}
		$system = $context->targetSection('system');
		if (!ImportContext::has($system, 'enablenatreflectionproxy')) {
			$context->element($system, 'enablenatreflectionproxy', 'yes');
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
			try {
				$error = $this->add($context, $outbound, 'mapping', $this->mapping($context, $rule, $index));
			} catch (InvalidArgumentException | InvalidField $failure) {
				$error = $failure->getMessage();
			}
			if ($error === null) {
				continue;
			}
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

	private static function unknown(DOMElement $entry, array $known): void {
		foreach (ImportContext::children($entry) as $child) {
			if (!in_array($child->tagName, [...$known, ...self::ENTRY_META], true) && ImportContext::populated($child)) {
				throw new InvalidArgumentException("the option \"{$child->tagName}\" is not supported");
			}
		}
	}

	private static function description(DOMElement $entry, array $record): array {
		$description = ImportContext::plain(ImportContext::text($entry, 'descr'), 255);
		return $description === '' ? $record : $record + ['description' => $description];
	}

	private function mapping(ImportContext $context, DOMElement $rule, int $index): array {
		self::unknown($rule, ['source', 'destination', 'sourceport', 'dstport', 'target', 'targetip', 'targetip_subnet', 'target_subnet', 'natport',
			'staticnatport', 'eimnat', 'nonat', 'nosync', 'poolopts', 'source_hash_key', 'interface', 'protocol', 'ipprotocol', 'disabled', 'descr']);
		$nonat = ImportContext::has($rule, 'nonat');
		$record = ['id' => self::id('outbound', $index), 'enabled' => !ImportContext::has($rule, 'disabled'),
			'action' => $nonat ? 'no_nat' : 'nat', 'protocol' => strtolower(ImportContext::text($rule, 'protocol')) ?: 'any'];
		if (!in_array($record['protocol'], OutboundMapping::PROTOCOLS, true)) {
			throw new InvalidArgumentException("the protocol \"{$record['protocol']}\" is not supported");
		}
		$interface = ImportContext::text($rule, 'interface');
		if ($interface !== '' && $interface !== 'wan') {
			if (!InterfaceBinding::validRole($interface)) {
				throw new InvalidArgumentException("the interface \"$interface\" is not supported");
			}
			$record['interface'] = $interface;
		}
		$literals = [];
		foreach (['source' => 'sourceport', 'destination' => 'dstport'] as $side => $portField) {
			$element = ImportContext::children($rule, $side)[0] ?? null;
			$value = ImportContext::text($element, 'network') ?: ImportContext::text($element, 'address');
			$record[$side] = ImportContext::has($element, 'any') || $value === 'any' ? 'any' : $this->selector($context, $element, $side);
			if (IpLiteral::parse($record[$side]) !== null) {
				$literals[] = IpLiteral::parse($record[$side])->version();
			}
			if (in_array($record['protocol'], OutboundMapping::PORT_PROTOCOLS, true)) {
				$ports = $this->ports($context, ImportContext::text($rule, $portField), $side, $record['protocol']);
				if ($ports === null) {
					throw new InvalidArgumentException("the $side port is not supported");
				}
				$record += $ports;
			}
			if (ImportContext::has($element, 'not') && $record[$side] !== 'any') {
				$record[$side . '_not'] = true;
			}
		}
		if (!$nonat) {
			$record += $this->translationTarget($context, $rule, $interface ?: 'wan', $index);
			$target = IpLiteral::parse($record['target'] ?? '');
			if ($target !== null) {
				$literals[] = $target->version();
			}
			$port = ImportContext::text($rule, 'natport');
			if (ImportContext::has($rule, 'staticnatport') && in_array($record['protocol'], ['any', ...OutboundMapping::PORT_PROTOCOLS], true)) {
				$record['static_port'] = true;
			} elseif ($port !== '' && in_array($record['protocol'], ['any', ...OutboundMapping::PORT_PROTOCOLS], true)) {
				if (preg_match('/\A([0-9]{1,5})(?::([0-9]{1,5}))?\z/', $port, $match) !== 1) {
					throw new InvalidArgumentException('a translated port alias is not supported');
				}
				$record['nat_port'] = (int)$match[1];
				if (isset($match[2])) {
					$record['nat_port_end'] = (int)$match[2];
				}
			}
			if (ImportContext::has($rule, 'eimnat')) {
				if (!in_array($record['protocol'], ['udp', 'tcp/udp'], true)) {
					throw new InvalidArgumentException('endpoint-independent NAT needs UDP');
				}
				$record['endpoint_independent'] = true;
			}
		}
		$family = $this->family($context, ImportContext::text($rule, 'ipprotocol'), $literals, $record);
		if ($family !== 'inet') {
			$record['family'] = $family;
		}
		if (ImportContext::has($rule, 'nosync')) {
			$record['no_sync'] = true;
		}
		return OutboundMapping::fromFields(self::description($rule, $record))->fields;
	}

	/** An unset 1.2 address family follows the literal addresses; without any it translates both, unless an alias holds only one. */
	private function family(ImportContext $context, string $stored, array $literals, array $record): string {
		if ($stored === 'inet' || $stored === 'inet6') {
			return $stored;
		}
		if ($literals !== []) {
			return count(array_unique($literals)) > 1 ? throw new InvalidArgumentException('it mixes IPv4 and IPv6 addresses')
				: ($literals[0] === 6 ? 'inet6' : 'inet');
		}
		foreach ([$record['source'], $record['destination'], $record['target'] ?? ''] as $value) {
			if (!str_starts_with($value, '@')) {
				continue;
			}
			foreach ($context->entries('aliases/alias') as $alias) {
				if (ImportContext::text($alias, 'name') === substr($value, 1)) {
					$members = preg_split('/\s+/', ImportContext::text($alias, 'address'), -1, PREG_SPLIT_NO_EMPTY);
					if (!array_any($members, static fn(string $member): bool => str_contains($member, ':'))) {
						return 'inet';
					}
				}
			}
		}
		return 'inet46';
	}

	/** The translation address and pool options: empty for the interface address. */
	private function translationTarget(ImportContext $context, DOMElement $rule, string $interface, int $index): array {
		$target = ImportContext::text($rule, 'target');
		$bits = ImportContext::text($rule, 'target_subnet');
		if ($target === 'other-subnet') {
			$target = ImportContext::text($rule, 'targetip');
			$bits = ImportContext::text($rule, 'targetip_subnet');
		}
		if ($target === '' || $target === $interface . 'ip') {
			return [];
		}
		if (($context->aliases[$target] ?? null) === 'address') {
			$target = '@' . $target;
		} elseif (preg_match('/\A(wan|lan|opt[0-9]+)ip\z/', $target, $match) === 1) {
			$this->requireAssigned($context, $match[1]);
			return ['target' => 'address:' . $match[1]];
		} elseif (IpLiteral::parse($target) !== null) {
			$target = (string)preg_replace('~/32\z~', '', $bits === '' || str_contains($target, '/') ? $target : "$target/$bits");
			$target = str_contains($target, ':') ? (string)preg_replace('~/128\z~', '', $target) : $target;
		} else {
			throw new InvalidArgumentException("the translation address \"$target\" is not supported");
		}
		$record = ['target' => $target];
		$pool = ImportContext::text($rule, 'poolopts');
		// 1.2 writes pool options for subnets and aliases only.
		if ($pool !== '' && (str_starts_with($target, '@') || str_contains($target, '/'))) {
			$record['pool_options'] = $pool;
			if ($pool === 'source-hash') {
				$key = ImportContext::text($rule, 'source_hash_key');
				$record['source_hash_key'] = preg_match('/\A0x[0-9a-fA-F]{32}\z/D', $key) === 1 ? strtolower($key)
					: '0x' . substr(hash('sha256', "freesense-import-1.2\0source-hash\0$index\0$key"), 0, 32);
			}
		}
		return $record;
	}

	/** Numeric, named service or alias port selectors, `$side . '_port'`; null when they cannot be expressed. */
	private function ports(ImportContext $context, string $port, string $side, string $protocol): ?array {
		if ($port === '' || $port === 'any') {
			return [];
		}
		if (($context->aliases[$port] ?? null) === 'port') {
			return [$side . '_port_alias' => $port];
		}
		$parts = preg_split('/[-:]/', $port);
		$bounds = array_map(static fn(string $part): int|false => self::service($part, $protocol), $parts);
		if (count($bounds) > 2 || in_array(false, $bounds, true)) {
			return null;
		}
		[$first, $last] = [$bounds[0], $bounds[1] ?? $bounds[0]];
		return [$side . '_port' => $first] + ($last === $first ? [] : [$side . '_port_end' => $last]);
	}

	/** A port number or the number of a named service. */
	private static function service(string $text, string $protocol): int|false {
		$number = ctype_digit($text) ? (int)$text : getservbyname($text, $protocol === 'udp' ? 'udp' : 'tcp');
		return $number === false || $number < 1 || $number > 65535 ? false : $number;
	}

	private function forwards(ImportContext $context): void {
		$section = null;
		$positions = [0];
		foreach ($context->entries('nat/rule') as $index => $rule) {
			$name = ImportContext::plain(ImportContext::text($rule, 'descr'), 80);
			$label = 'Port forward ' . ($index + 1) . ($name === '' ? '' : " \"$name\"");
			$disabled = ImportContext::has($rule, 'disabled');
			try {
				$record = $this->forward($context, $rule, $index);
				$section ??= $context->targetSection('port_forwards');
				$association = ImportContext::text($rule, 'associated-rule-id');
				$permits = $association === 'pass' && !ImportContext::has($rule, 'nordr');
				$linked = $association === '' || $association === 'pass' || ImportContext::has($rule, 'nordr')
					? null : ($context->associations[$association] ?? null);
				// A "pass" forward 2.0 cannot permit itself still translates; only less is allowed until a rule passes the traffic.
				$error = $this->translate($context, $section, $record, $permits, $linked);
				if ($error !== null && $permits) {
					$permits = false;
					$error = $this->translate($context, $section, $record, false, null);
					if ($error === null && !$disabled) {
						$context->unsupported("$label is imported without its filter pass: add a firewall rule for the redirected traffic.");
					}
				}
				// A switched off exception would let other forwards catch its traffic: that is no way to keep it.
				if ($error !== null && $record['enabled'] && !isset($record['no_redirect'])) {
					// Keep the settings, switched off, when only the enabled form cannot be applied.
					$off = $this->translate($context, $section, ['enabled' => false] + $record, false, $linked);
					if ($off === null) {
						$context->unsupported("$label is imported DISABLED: " . rtrim($error, '.') . '.');
						continue;
					}
				}
				if ($error !== null) {
					throw new InvalidArgumentException($error);
				}
				if ($permits && !$disabled) {
					$context->note('Port forwards permit their traffic after your interface rules: a block rule on the WAN now also stops forwarded traffic.');
				}
			} catch (NoEffect $why) {
				$context->note("$label has no effect in 1.2 ({$why->getMessage()}) and is not imported.");
			} catch (InvalidArgumentException | InvalidField $error) {
				$text = "$label is not imported: " . rtrim($error->getMessage(), '.') . '.';
				if ($disabled) {
					$context->note("Disabled: $text");
				} elseif (ImportContext::has($rule, 'nordr')) {
					$context->lost(ImportContext::EXCEPTION, "$text Without this exception other forwards would catch its traffic.");
				} else {
					$context->unsupported($text);
				}
			} finally {
				$positions[$index + 1] = $section === null ? 0 : count(ImportContext::children($section));
			}
		}
		if ($section !== null && ImportContext::children($section) === []) {
			$section->remove();
		}
		$this->separators($context, $positions);
	}

	/** @param array<int,int> $positions the number of imported forwards above each 1.2 row */
	private function separators(ImportContext $context, array $positions): void {
		$source = $context->section('nat/separator');
		$rows = [];
		foreach ($source === null ? [] : ImportContext::children($source) as $index => $separator) {
			$text = ImportContext::plain(ImportContext::text($separator, 'text'), 255);
			if ($text === '' || count($rows) >= ForwardSeparators::MAX) {
				continue;
			}
			$row = preg_match('/([0-9]+)/', ImportContext::text($separator, 'row'), $match) === 1 ? (int)$match[1] : 0;
			$rows[] = ['id' => self::id('separator', $index), 'color' => self::COLORS[ImportContext::text($separator, 'color')] ?? 'info',
				'text' => $text, 'position' => $positions[$row] ?? end($positions)];
		}
		if ($rows === []) {
			return;
		}
		$section = $context->targetSection('forward_separators');
		foreach ($rows as $row) {
			$node = $context->element($section, 'separator');
			foreach ($row as $key => $value) {
				$context->element($node, $key, (string)$value);
			}
		}
	}

	/** Add the forward in its permitting or translation only form, otherwise return why 2.0 does not accept that form. */
	private function translate(ImportContext $context, DOMElement $section, array $record, bool $permits, ?string $linked): ?string {
		try {
			$record = PortForward::fromFields($permits ? $record
				: $record + ['filter' => PortForward::RULES] + ($linked === null ? [] : ['rule' => $linked]))->fields();
		} catch (InvalidArgumentException | InvalidField $error) {
			return $error->getMessage();
		}
		return $this->add($context, $section, 'forward', $record);
	}

	/** The forward without its filter association; what only a translation only forward holds is left out where 1.2 allows. */
	private function forward(ImportContext $context, DOMElement $rule, int $index): array {
		self::unknown($rule, ['source', 'destination', 'ipprotocol', 'protocol', 'target', 'local-port', 'interface', 'descr', 'associated-rule-id',
			'disabled', 'nordr', 'nosync', 'natreflection']);
		$family = match (ImportContext::text($rule, 'ipprotocol')) {
			'', 'inet' => 'inet', 'inet6' => 'inet6', default => throw new InvalidArgumentException('its address family is not supported'),
		};
		$interface = ImportContext::text($rule, 'interface') ?: 'wan';
		if (!InterfaceBinding::validRole($interface)) {
			throw new InvalidArgumentException("the interface \"$interface\" is not supported");
		}
		$this->requireAssigned($context, $interface);
		$nordr = ImportContext::has($rule, 'nordr');
		$protocol = strtolower(ImportContext::text($rule, 'protocol')) ?: 'any';
		$record = ['id' => self::id('forward', $index), 'enabled' => !ImportContext::has($rule, 'disabled'), 'protocol' => $protocol];
		if ($family === 'inet6') {
			$record['family'] = $family;
		}
		if ($interface !== 'wan') {
			$record['interface'] = $interface;
		}
		$destination = ImportContext::children($rule, 'destination')[0] ?? null;
		$record += $this->destination($context, $destination, $interface, $family);
		$ported = in_array($protocol, PortForward::PORT_PROTOCOLS, true);
		$public = [];
		if ($ported) {
			$port = ImportContext::text($destination, 'port');
			$public = $this->ports($context, $port, 'public', $protocol)
				?? throw new InvalidArgumentException('it needs a numeric destination port, range or port alias');
			$record += $public ?: ($public = ['public_port' => 1, 'public_port_end' => 65535]);
		}
		if ($nordr) {
			$record['no_redirect'] = true;
		} else {
			$target = ImportContext::text($rule, 'target');
			if (($context->aliases[$target] ?? null) === 'address') {
				$target = '@' . $target;
			} elseif (preg_match('/\A(wan|lan|opt[0-9]+)ip\z/', $target, $match) === 1) {
				$this->requireAssigned($context, $match[1]);
				$target = 'address:' . $match[1];
			}
			$record['target'] = $target;
			if ($ported) {
				$record += $this->targetPort($context, ImportContext::text($rule, 'local-port'), $public, $protocol);
			}
		}
		$reflection = ImportContext::text($rule, 'natreflection');
		if ($reflection !== '') {
			// 1.2 "enable" is NAT + Proxy, which does nothing for IPv6 and protocols other than TCP and UDP.
			$record['reflection'] = match ($reflection) {
				'disable' => 'disable', 'purenat' => 'purenat',
				'enable' => $family === 'inet' && in_array($protocol, ['tcp', 'udp', 'tcp/udp'], true) ? 'proxy' : 'disable',
				default => throw new InvalidArgumentException('its NAT reflection setting is not supported'),
			};
		}
		if (ImportContext::has($rule, 'nosync')) {
			$record['no_sync'] = true;
		}
		$source = ImportContext::children($rule, 'source')[0] ?? null;
		if (!ImportContext::has($source, 'any')) {
			$record['source'] = $this->selector($context, $source, 'source');
			if (ImportContext::has($source, 'not')) {
				$record['source_not'] = true;
			}
		}
		if ($ported) {
			$ports = $this->ports($context, ImportContext::text($source, 'port'), 'source', $protocol);
			if ($ports === null) {
				throw new InvalidArgumentException('the source port is not supported');
			}
			$record += $ports;
		}
		return self::description($rule, $record);
	}

	private function targetPort(ImportContext $context, string $local, array $public, string $protocol): array {
		if (isset($public['public_port_alias'])) {
			if ($local === '' || $local === $public['public_port_alias']) {
				return [];
			}
		} elseif ($local === '') {
			return ['target_port' => $public['public_port']];
		}
		if (($context->aliases[$local] ?? null) === 'port') {
			return ['target_port_alias' => $local];
		}
		$port = self::service($local, $protocol);
		return $port === false ? throw new InvalidArgumentException('the target port is unknown or its alias was not imported')
			: ['target_port' => $port];
	}

	/** Empty for the address of the forward's own interface, an alias address of the WAN, or the 2.0 destination selector. */
	private function destination(ImportContext $context, ?DOMElement $element, string $interface, string $family): array {
		$not = ImportContext::has($element, 'not');
		if (ImportContext::has($element, 'any')) {
			return $not ? throw new NoEffect('it matches no destination') : ['destination' => 'any'];
		}
		$address = ImportContext::text($element, 'address');
		$configured = ImportContext::text($context->section('interfaces/' . $interface), $family === 'inet6' ? 'ipaddrv6' : 'ipaddr');
		if (!$not && (ImportContext::text($element, 'network') === $interface . 'ip' || ($address !== '' && $address === $configured))) {
			return [];
		}
		if (!$not && $interface === 'wan') {
			foreach (VirtualIps::choices($context->target, 'wan', $family === 'inet6' ? 6 : 4) as $id => $vip) {
				if ($address === $vip['address'] && ($family === 'inet6' || ImportContext::text($context->section('interfaces/wan'), 'ipaddr') !== 'dhcp')) {
					return ['public_vip' => $id];
				}
			}
		}
		return ['destination' => $this->selector($context, $element, 'destination')] + ($not ? ['destination_not' => true] : []);
	}

	/** The 2.0 selector of a 1.2 NAT source or destination. */
	private function selector(ImportContext $context, ?DOMElement $element, string $side): string {
		$network = ImportContext::text($element, 'network');
		if ($network === '(self)') {
			return 'self';
		}
		if (preg_match('/\A(wan|lan|opt[0-9]+)(ip)?\z/', $network, $match) === 1) {
			$this->requireAssigned($context, $match[1]);
			return (($match[2] ?? '') === '' ? 'network:' : 'address:') . $match[1];
		}
		// Outbound NAT keeps literals and aliases in `network` as well.
		$address = ImportContext::text($element, 'address') ?: $network;
		if ($address === '(self)') {
			return 'self';
		}
		if (($context->aliases[$address] ?? null) === 'address') {
			return '@' . $address;
		}
		return AliasConverter::address($address) ?? throw new InvalidArgumentException("the $side must be an address, network or address alias");
	}

	private function requireAssigned(ImportContext $context, string $role): void {
		$interface = ImportContext::find($context->target->documentElement, 'interfaces/' . $role);
		if (!ImportContext::has($interface, 'enable') || ImportContext::text($interface, 'if') === '') {
			throw new NoEffect("it refers to the disabled interface $role");
		}
	}

	private function oneToOne(ImportContext $context): void {
		$section = null;
		foreach ($context->entries('nat/onetoone') as $index => $rule) {
			$name = ImportContext::plain(ImportContext::text($rule, 'descr'), 80);
			$label = '1:1 mapping ' . ($index + 1) . ($name === '' ? '' : " \"$name\"");
			$disabled = ImportContext::has($rule, 'disabled');
			// 1.2 writes both flags as elements that may be empty or "false".
			$exception = ImportContext::has($rule, 'nobinat') && ImportContext::text($rule, 'nobinat') !== 'false';
			$disabled = $disabled && ImportContext::text($rule, 'disabled') !== 'false';
			try {
				$record = $this->binat($context, $rule, $index, $exception, $disabled);
				$section ??= $context->targetSection('one_to_one');
				$error = $this->add($context, $section, 'mapping', $record);
				if ($error !== null && $record['enabled'] && !$exception) {
					$off = $this->add($context, $section, 'mapping', ['enabled' => false] + $record);
					if ($off === null) {
						$context->unsupported("$label is imported DISABLED: " . rtrim($error, '.') . '.');
						continue;
					}
				}
				if ($error !== null) {
					throw new InvalidArgumentException($error);
				}
			} catch (NoEffect $why) {
				$context->note("$label has no effect in 1.2 ({$why->getMessage()}) and is not imported.");
			} catch (InvalidArgumentException | InvalidField $error) {
				$text = "$label is not imported: " . rtrim($error->getMessage(), '.') . '.';
				if ($disabled) {
					$context->note("Disabled: $text");
				} elseif ($exception) {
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

	private function binat(ImportContext $context, DOMElement $rule, int $index, bool $exception, bool $disabled): array {
		self::unknown($rule, ['external', 'source', 'destination', 'interface', 'ipprotocol', 'descr', 'disabled', 'natreflection', 'nobinat']);
		$interface = ImportContext::text($rule, 'interface') ?: 'wan';
		if (!InterfaceBinding::validRole($interface)) {
			throw new InvalidArgumentException("the interface \"$interface\" is not supported");
		}
		$this->requireAssigned($context, $interface);
		$source = ImportContext::children($rule, 'source')[0] ?? null;
		$destination = ImportContext::children($rule, 'destination')[0] ?? null;
		$internal = ImportContext::has($source, 'any') || ImportContext::text($source, 'address') === 'any' ? 'any'
			: $this->selector($context, $source, 'source');
		$external = ImportContext::text($rule, 'external');
		if (preg_match('/\A(wan|lan|opt[0-9]+)(ip)?\z/', $external, $match) === 1) {
			$this->requireAssigned($context, $match[1]);
			$external = 'address:' . $match[1];
		}
		$family = ImportContext::text($rule, 'ipprotocol') === 'inet6' || str_contains($external . $internal, '::') ? 'inet6' : 'inet';
		$record = ['id' => self::id('one-to-one', $index), 'enabled' => !$disabled, 'internal' => $internal,
			'destination' => ImportContext::has($destination, 'any') ? 'any' : $this->selector($context, $destination, 'destination')];
		if ($external !== '' && !$exception) {
			$record['external'] = $external;
		}
		if ($family === 'inet6') {
			$record['family'] = $family;
		}
		if ($interface !== 'wan') {
			$record['interface'] = $interface;
		}
		if ($exception) {
			$record['no_binat'] = true;
		}
		if (ImportContext::has($source, 'not')) {
			$record['internal_not'] = true;
		}
		if (ImportContext::has($destination, 'not')) {
			$record['destination_not'] = true;
		}
		$reflection = ImportContext::text($rule, 'natreflection');
		if (in_array($reflection, OneToOneMapping::REFLECTION, true)) {
			$record['reflection'] = $reflection;
		}
		return OneToOneMapping::fromFields(self::description($rule, $record))->fields;
	}

	private function npt(ImportContext $context): void {
		$section = null;
		foreach ($context->entries('nat/npt') as $index => $rule) {
			$name = ImportContext::plain(ImportContext::text($rule, 'descr'), 80);
			$label = 'NPt mapping ' . ($index + 1) . ($name === '' ? '' : " \"$name\"");
			$disabled = ImportContext::has($rule, 'disabled') && ImportContext::text($rule, 'disabled') !== 'false';
			try {
				$record = $this->prefixes($context, $rule, $index, $disabled);
				$section ??= $context->targetSection('npt');
				$error = $this->add($context, $section, 'mapping', $record);
				if ($error !== null) {
					throw new InvalidArgumentException($error);
				}
			} catch (NoEffect $why) {
				$context->note("$label has no effect in 1.2 ({$why->getMessage()}) and is not imported.");
			} catch (InvalidArgumentException | InvalidField $error) {
				$text = "$label is not imported: " . rtrim($error->getMessage(), '.') . '.';
				$disabled ? $context->note("Disabled: $text") : $context->unsupported($text);
			}
		}
		if ($section !== null && ImportContext::children($section) === []) {
			$section->remove();
		}
	}

	private function prefixes(ImportContext $context, DOMElement $rule, int $index, bool $disabled): array {
		self::unknown($rule, ['source', 'destination', 'interface', 'ipprotocol', 'descr', 'disabled', 'nosync']);
		$source = ImportContext::children($rule, 'source')[0] ?? null;
		$destination = ImportContext::children($rule, 'destination')[0] ?? null;
		if (ImportContext::has($source, 'not') || ImportContext::has($destination, 'not')) {
			// 1.2 writes no rule for an inverted prefix.
			throw new NoEffect('an inverted prefix is never translated');
		}
		$interface = ImportContext::text($rule, 'interface') ?: 'wan';
		if (!InterfaceBinding::validRole($interface)) {
			throw new InvalidArgumentException("the interface \"$interface\" is not supported");
		}
		$this->requireAssigned($context, $interface);
		$track = ImportContext::text($destination, 'network');
		if ($track !== '' && !str_contains($track, ':')) {
			$this->requireAssigned($context, $track);
		}
		$record = ['id' => self::id('npt', $index), 'enabled' => !$disabled, 'internal' => ImportContext::text($source, 'address'),
			'external' => $track !== '' && !str_contains($track, ':') ? "track:$track" : (ImportContext::text($destination, 'address') ?: $track)];
		if ($interface !== 'wan') {
			$record['interface'] = $interface;
		}
		return NptMapping::fromFields(self::description($rule, $record))->fields;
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
