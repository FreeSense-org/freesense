<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\IcmpTypes;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use DomainException;

/**
 * `filter/rule` becomes the ordered `firewall` section. Order, action, direction and every match are preserved exactly; a
 * rule with anything 2.0 cannot express is listed and left out, never converted into a broader rule.
 */
final class FirewallConverter implements SectionConverter {
	private const array KNOWN = ['id', 'tracker', 'type', 'ipprotocol', 'interface', 'descr', 'created', 'updated', 'floating', 'quick',
		'direction', 'log', 'disabled', 'protocol', 'source', 'destination', 'icmptype', 'statetype', 'associated-rule-id', 'label',
		'labels', 'category', 'force_category', 'tag', 'tagged', 'nottagged', 'gateway'];

	/** Options whose presence alone switches them on. */
	private const array FLAGS = ['tcpflags_any' => 'matches any TCP flags', 'allowopts' => 'allows IP options',
		'disablereplyto' => 'disables reply-to', 'nopfsync' => 'does not synchronize its states'];

	/** Options that are on when they hold a value. */
	private const array VALUES = ['sched' => 'has a schedule (it is never imported as an always active rule)', 'os' => 'matches an operating system fingerprint',
		'tcpflags1' => 'matches specific TCP flags', 'tcpflags2' => 'matches specific TCP flags', 'dscp' => 'matches a DSCP value',
		'vlanprio' => 'matches a VLAN priority', 'vlanprioset' => 'sets a VLAN priority', 'defaultqueue' => 'assigns a traffic shaper queue',
		'ackqueue' => 'assigns a traffic shaper queue', 'dnpipe' => 'assigns a limiter', 'pdnpipe' => 'assigns a limiter', 'max' => 'limits its states',
		'max-src-nodes' => 'limits its source hosts', 'max-src-states' => 'limits states per source', 'max-src-conn' => 'limits connections per source',
		'max-src-conn-rate' => 'limits the connection rate', 'max-src-conn-rates' => 'limits the connection rate', 'statetimeout' => 'sets a state timeout',
		'statepolicy' => 'sets a state policy', 'source-track' => 'tracks sources', 'nat' => 'translates the address family (NAT64)',
		];

	private const array PROTOCOLS = ['any', 'tcp', 'udp', 'tcp/udp', 'icmp', 'esp', 'ah', 'gre', 'igmp', 'ospf'];

	private const array ICMP = [
		'inet' => ['echorep' => 0, 'unreach' => 3, 'squench' => 4, 'redir' => 5, 'althost' => 6, 'echoreq' => 8, 'routeradv' => 9,
			'routersol' => 10, 'timex' => 11, 'paramprob' => 12, 'timereq' => 13, 'timerep' => 14, 'inforeq' => 15, 'inforep' => 16,
			'maskreq' => 17, 'maskrep' => 18],
		'inet6' => ['unreach' => 1, 'toobig' => 2, 'timex' => 3, 'paramprob' => 4, 'echoreq' => 128, 'echorep' => 129, 'groupqry' => 130,
			'listqry' => 130, 'grouprep' => 131, 'listenrep' => 131, 'groupterm' => 132, 'listendone' => 132, 'routersol' => 133,
			'routeradv' => 134, 'neighbrsol' => 135, 'neighbradv' => 136, 'redir' => 137, 'routrrenum' => 138],
	];

	private int $count = 0;
	private ?DOMElement $section = null;
	/** @var list<DOMElement> rules added since the last successful compile */
	private array $pending = [];
	/** @var array<string,array{int,DOMElement}> 2.0 rule id => position in the 1.2 list and the 1.2 rule */
	private array $origins = [];

	public function sections(): array {
		return ['filter', 'ifgroups', 'interface_groups', 'firewall'];
	}

	public function convert(ImportContext $context): void {
		$this->count = 0;
		$this->section = null;
		$this->pending = [];
		foreach (['interface_groups', 'firewall'] as $foreign) {
			if ($context->section($foreign) !== null) {
				$context->unsupported("The section \"$foreign\" is not part of a 1.2 configuration and is not imported.");
			}
		}
		$this->groups($context);
		foreach ($context->section('filter') === null ? [] : ImportContext::children($context->section('filter')) as $child) {
			if ($child->tagName === 'bypassstaticroutes') {
				$context->targetSection('filter')->appendChild($context->target->importNode($child, true));
			} elseif ($child->tagName === 'separator') {
				$context->note('Rule separators are not carried over.');
			} elseif ($child->tagName !== 'rule' && ImportContext::populated($child)) {
				$context->unsupported("The firewall setting \"{$child->tagName}\" is not imported.");
			}
		}
		// Even without a single rule the section records that this policy is the imported one.
		$this->section = $context->targetSection('firewall');
		foreach ($context->entries('filter/rule') as $index => $rule) {
			$this->rule($context, $rule, $index);
		}
		$this->verify($context);
		// A rule the native owners refused permits nothing any more.
		$context->associated = array_filter($context->associated,
			static fn(array $entry): bool => array_all($entry['nodes'], static fn(DOMElement $node): bool => $node->parentNode !== null));
		$this->unenforced($context);
	}

	/** A block rule on a list that starts empty stops nothing until the first download: the operator has to accept that. */
	private function unenforced(ImportContext $context): void {
		foreach (ImportContext::children($this->section, 'rule') as $node) {
			if ($node->getAttribute('enabled') !== 'true' || !in_array($node->getAttribute('action'), ['block', 'reject'], true)) {
				continue;
			}
			foreach (['source', 'destination'] as $side) {
				$name = substr($node->getAttribute($side), 1);
				if (str_starts_with($node->getAttribute($side), '@') && isset($context->unseeded[$name]) && $node->getAttribute($side . '_not') !== 'true') {
					$context->unsupported('Firewall rule ' . $this->origins[$node->getAttribute('id')][0] . ' (' . $node->getAttribute('action')
						. ', "' . $node->getAttribute('description') . "\") is NOT enforced until the list of the alias \"$name\" has been downloaded.");
				}
			}
		}
	}

	/**
	 * Compile what was added. Compiling after every rule would be quadratic, so a failing list is cut in halves until the
	 * rules the native owners refuse are found; each is removed and reported.
	 */
	private function verify(ImportContext $context): void {
		$candidates = $this->pending;
		$this->pending = [];
		if ($candidates === [] || $context->compileError() === null) {
			return;
		}
		$anchors = [];
		foreach ($candidates as $node) {
			$node->remove();
			$anchors[] = $node;
		}
		$this->restore($context, $anchors);
	}

	/** @param list<DOMElement> $nodes removed rules, in order; append those that compile */
	private function restore(ImportContext $context, array $nodes): void {
		foreach ($nodes as $node) {
			$this->section->appendChild($node);
		}
		$error = $context->compileError();
		if ($error === null) {
			return;
		}
		foreach ($nodes as $node) {
			$node->remove();
		}
		if (count($nodes) > 1) {
			foreach (array_chunk($nodes, intdiv(count($nodes) + 1, 2)) as $half) {
				$this->restore($context, $half);
			}
			return;
		}
		$this->count--;
		$node = $nodes[0];
		[$number, $rule] = $this->origins[$node->getAttribute('id')];
		$label = "Firewall rule $number (" . $node->getAttribute('interface') . ', ' . $node->getAttribute('action') . ', "'
			. $node->getAttribute('description') . '")';
		$this->refuse($context, $rule, "$label is not imported: " . rtrim($error, '.') . '.');
	}

	/** Report a rule that is left out. The one place that says what its loss means, for records and compiled policies. */
	private function refuse(ImportContext $context, DOMElement $rule, string $text): void {
		if (ImportContext::has($rule, 'disabled')) {
			$context->lost(ImportContext::INACTIVE, "Disabled: $text");
		} elseif ($this->packageRule($rule)) {
			// The package is not installed by the import; the operator accepts that its blocks are gone until it is.
			$context->lost(ImportContext::FEATURE, "$text pfBlockerNG made this rule for its own lists: it is NOT active until the package is set up again.");
		} elseif (in_array(ImportContext::text($rule, 'type'), ['block', 'reject'], true)) {
			$context->lost(ImportContext::BLOCK, "$text It is a BLOCK rule: without it, later rules would allow what it stops. In 1.2, rewrite or disable it.");
		} elseif (($tag = ImportContext::text($rule, 'tag')) !== '' && $this->tagDecides($context, $tag)) {
			$context->lost(ImportContext::DEPENDENCY, "$text Other rules test the tag \"$tag\" it sets: without it they would no longer stop that traffic. "
				. 'In 1.2, rewrite or disable it.');
		} elseif (ImportContext::text($rule, 'gateway') !== '') {
			$context->lost(ImportContext::ROUTING, "$text Without it its traffic would leave through another gateway. In 1.2, remove the gateway or disable the rule.");
		} else {
			$context->lost(ImportContext::FEATURE, $text);
		}
	}

	/** A pfBlockerNG rule: its description and the alias it matches both carry the package's prefix. */
	private function packageRule(DOMElement $rule): bool {
		return preg_match('/\ApfB_/', ImportContext::text($rule, 'descr')) === 1
			&& array_any(['source', 'destination'], static fn(string $side): bool => str_starts_with(ImportContext::text($rule, "$side/address"), 'pfB_'));
	}

	/** Whether losing the tag would let an enabled rule allow more: a block that matches it, or a pass that matches its absence. */
	private function tagDecides(ImportContext $context, string $tag): bool {
		return array_any($context->entries('filter/rule'), static fn(DOMElement $rule): bool => !ImportContext::has($rule, 'disabled')
			&& ImportContext::text($rule, 'tagged') === $tag
			&& in_array(ImportContext::text($rule, 'type'), ['block', 'reject'], true) !== ImportContext::has($rule, 'nottagged'));
	}

	private function groups(ImportContext $context): void {
		foreach ($context->entries('ifgroups/ifgroupentry') as $entry) {
			$name = ImportContext::text($entry, 'ifname');
			try {
				$members = preg_split('/\s+/', ImportContext::text($entry, 'members'), -1, PREG_SPLIT_NO_EMPTY);
				$view = InterfaceGroups::save($context->target, InterfaceGroups::snapshot($context->target)['revision'], null, $name,
					ImportContext::plain(ImportContext::text($entry, 'descr'), 255), $members);
				foreach ($view['groups'] as $group) {
					if ($group['name'] === $name) {
						$context->groups[$name] = 'group:' . $group['id'];
					}
				}
			} catch (InvalidArgumentException | InvalidField | DomainException $error) {
				$context->unsupported("Interface group \"$name\" is not imported: " . $error->getMessage());
			}
		}
	}

	private function assigned(ImportContext $context, string $role): bool {
		$interface = ImportContext::find($context->target->documentElement, 'interfaces/' . $role);
		return ImportContext::has($interface, 'enable') && ImportContext::text($interface, 'if') !== '';
	}

	private function rule(ImportContext $context, DOMElement $rule, int $index): void {
		$disabled = ImportContext::has($rule, 'disabled');
		$floating = ImportContext::text($rule, 'floating') === 'yes';
		$action = ImportContext::text($rule, 'type');
		$action = in_array($action, ['block', 'reject', 'match'], true) ? $action : 'pass';
		$interface = ImportContext::text($rule, 'interface');
		$description = ImportContext::plain(ImportContext::text($rule, 'descr'), 255);
		$where = $floating ? 'floating' : ($interface === '' ? 'no interface' : $context->interfaceName($interface));
		$label = 'Firewall rule ' . ($index + 1) . " ($where, $action" . ($description === '' ? '' : ", \"$description\"") . ')';
		$reasons = [];
		$records = [];
		try {
			$base = ['action' => $action];
			if ($floating) {
				$interfaces = $this->floatingInterfaces($context, $interface);
				$direction = ImportContext::text($rule, 'direction');
				$base += ['traffic' => 'floating', 'direction' => in_array($direction, ['in', 'out'], true) ? $direction : 'any',
					'quick' => ImportContext::has($rule, 'quick'), 'interfaces' => $interfaces];
			} else {
				if ($action === 'match') {
					throw new InvalidArgumentException('a match rule on an interface tab is not supported');
				}
				$base['interface'] = $this->selector($context, $interface);
			}
			$reasons = $this->options($rule, $action);
			$families = match (ImportContext::text($rule, 'ipprotocol')) {
				'inet6' => ['inet6'], 'inet46' => ['inet', 'inet6'], default => ['inet'],
			};
			foreach ($families as $family) {
				$records[] = $this->record($context, $rule, $base, $family);
			}
		} catch (NoEffect $why) {
			$context->note("$label has no effect in 1.2 ({$why->getMessage()}) and is not imported.");
			return;
		} catch (InvalidArgumentException $error) {
			$reasons[] = $error->getMessage();
		}
		$before = $this->count;
		$added = [];
		if ($reasons === []) {
			foreach ($records as $family => $record) {
				if ($description !== '') {
					$record['description'] = $description;
				}
				$error = $this->append($context, $record, !$disabled, $index . '/' . $family . '/' . ImportContext::text($rule, 'tracker'), [$index + 1, $rule]);
				if ($error !== null) {
					$reasons[] = $error;
					break;
				}
				$added[] = $this->section->lastChild;
			}
		}
		$associated = ImportContext::text($rule, 'associated-rule-id');
		if ($reasons === []) {
			if ($associated !== '') {
				$context->associated[$associated] = ['rule' => $rule, 'enabled' => !$disabled, 'nodes' => $added];
			}
			return;
		}
		// A rule is imported for both address families or for neither.
		foreach ($added as $node) {
			$node->remove();
		}
		$this->pending = array_values(array_filter($this->pending, static fn(DOMElement $node): bool => $node->parentNode !== null));
		$this->count = $before;
		$text = $label . ' is not imported: it ' . implode('; it ', array_map(static fn(string $reason): string => self::phrase($reason), $reasons)) . '.';
		$this->refuse($context, $rule, $text);
	}

	private static function phrase(string $reason): string {
		$reason = rtrim($reason, '.');
		return preg_match('/\A(?:has|matches|sets|assigns|limits|routes|translates|tracks|allows|disables|does)\b/', $reason) === 1
			? $reason : "cannot be expressed: $reason";
	}

	/** @return list<string> */
	private function options(DOMElement $rule, string $action): array {
		$reasons = [];
		foreach (ImportContext::children($rule) as $child) {
			$name = $child->tagName;
			if (in_array($name, self::KNOWN, true)) {
				continue;
			}
			if (isset(self::FLAGS[$name])) {
				$reasons[] = self::FLAGS[$name];
			} elseif (!ImportContext::populated($child) || (str_starts_with($name, 'vlanprio') && trim($child->textContent) === 'none')) {
				continue;
			} else {
				$reasons[] = self::VALUES[$name] ?? "has the option \"$name\"";
			}
		}
		$state = ImportContext::text($rule, 'statetype');
		if ($action === 'pass' && $state !== '' && $state !== 'keep state') {
			$reasons[] = "has the state type \"$state\"";
		}
		return array_values(array_unique($reasons));
	}

	/** The 2.0 interface of a rule on an interface, group or VPN tab. */
	private function selector(ImportContext $context, string $interface): string {
		if (isset($context->groups[$interface])) {
			return $context->groups[$interface];
		}
		if (IngressLinks::builtin($interface)) {
			return $interface;
		}
		foreach ($context->entries('ifgroups/ifgroupentry') as $group) {
			if (ImportContext::text($group, 'ifname') === $interface) {
				throw new InvalidArgumentException("its interface group \"$interface\" was not imported");
			}
		}
		if ($interface !== '' && !InterfaceBinding::validRole($interface)) {
			// A package or VPN tab (WireGuard, for example): 1.2 enforces these rules, 2.0 has no place for them.
			throw new InvalidArgumentException("the interface tab \"$interface\" does not exist in 2.0, although 1.2 enforces its rules");
		}
		if ($interface === '' || !$this->assigned($context, $interface)) {
			throw new NoEffect('its interface is not enabled');
		}
		return $interface;
	}

	/** @return list<string> */
	private function floatingInterfaces(ImportContext $context, string $list): array {
		$named = array_values(array_filter(explode(',', $list), static fn(string $item): bool => $item !== '' && $item !== 'any'));
		$result = [];
		foreach ($named as $interface) {
			if (IngressLinks::builtin($interface)) {
				throw new InvalidArgumentException("floating rules cannot select the $interface interface");
			}
			try {
				$result[] = $this->selector($context, $interface);
			} catch (NoEffect) {
				$context->note("A floating rule names the disabled interface $interface; it is left out of the selection, as in 1.2.");
			}
		}
		if ($named !== [] && $result === []) {
			throw new NoEffect('none of its interfaces is enabled');
		}
		return array_values(array_unique($result));
	}

	private function record(ImportContext $context, DOMElement $rule, array $base, string $family): array {
		$source = ImportContext::children($rule, 'source')[0] ?? null;
		$destination = ImportContext::children($rule, 'destination')[0] ?? null;
		$protocol = strtolower(ImportContext::text($rule, 'protocol'));
		if ($protocol === '') {
			$protocol = ImportContext::text($source, 'port') . ImportContext::text($destination, 'port') === '' ? 'any' : 'tcp';
		}
		if (!in_array($protocol, self::PROTOCOLS, true)) {
			throw new InvalidArgumentException("the protocol \"$protocol\" is not supported");
		}
		$record = $base + ['source' => 'any', 'destination' => 'any'];
		foreach (['source' => $source, 'destination' => $destination] as $side => $element) {
			[$record[$side], $not] = $this->endpoint($context, $element, $family);
			if ($not) {
				$record[$side . '_not'] = true;
			}
		}
		if ($family !== 'inet') {
			$record['family'] = $family;
		}
		if ($protocol !== 'any') {
			$record['protocol'] = $protocol;
		}
		if (in_array($protocol, ['tcp', 'udp', 'tcp/udp'], true)) {
			foreach (['source' => $source, 'destination' => $destination] as $side => $element) {
				$record += $this->ports($context, ImportContext::text($element, 'port'), $side, $protocol);
			}
		}
		$types = ImportContext::text($rule, 'icmptype');
		if ($protocol === 'icmp' && $types !== '' && $types !== 'any') {
			$codes = [];
			foreach (explode(',', $types) as $type) {
				// 1.2 writes ICMP type 39 for "skip".
				$codes[] = $type === 'skip' ? 39 : (self::ICMP[$family][$type] ?? (ctype_digit($type) ? (int)$type
					: throw new InvalidArgumentException("the ICMP type \"$type\" is unknown for this address family")));
			}
			$record['icmp_types'] = array_values(array_unique($codes));
		}
		$gateway = ImportContext::text($rule, 'gateway');
		// 1.2 routes through the gateway of pass rules only.
		if ($gateway !== '' && $record['action'] === 'pass') {
			if (isset($record['traffic']) || str_starts_with($record['interface'] ?? '', 'group:')) {
				throw new InvalidArgumentException('policy routing is only possible on a rule of one interface');
			}
			if (isset($context->gatewayGroups[$gateway])) {
				$record['gateway_group'] = $context->gatewayGroups[$gateway];
			} else {
				$record['gateway'] = $context->gateways[$gateway] ?? throw new InvalidArgumentException("its gateway \"$gateway\" was not imported");
			}
			$record['gateway_unavailable'] = ImportContext::has($context->section('system'), 'skip_rules_gw_down') ? 'skip' : 'fallback';
		}
		if (ImportContext::has($rule, 'log')) {
			$record['log'] = true;
		}
		foreach (['tag', 'tagged'] as $field) {
			if (ImportContext::text($rule, $field) !== '') {
				$record[$field] = ImportContext::text($rule, $field);
			}
		}
		if (isset($record['tagged']) && ImportContext::has($rule, 'nottagged')) {
			$record['nottagged'] = true;
		}
		return $record;
	}

	/** @return array{0: string, 1: bool} the 2.0 selector and whether it is inverted */
	private function endpoint(ImportContext $context, ?DOMElement $element, string $family): array {
		if (ImportContext::has($element, 'any')) {
			return ['any', false];
		}
		$not = ImportContext::has($element, 'not');
		$network = ImportContext::text($element, 'network');
		if ($network !== '') {
			if ($network === '(self)') {
				return ['self', $not];
			}
			if (preg_match('/\A(wan|lan|opt[0-9]+)(ip)?\z/', $network, $match) === 1) {
				if (!$this->assigned($context, $match[1])) {
					throw new NoEffect("it refers to the disabled interface {$match[1]}");
				}
				return [($match[2] ?? '') === '' ? 'network:' . $match[1] : 'address:' . $match[1], $not];
			}
			throw new InvalidArgumentException("the network \"$network\" is not supported as a source or destination");
		}
		$address = ImportContext::text($element, 'address');
		if ($address === '') {
			throw new NoEffect('its source or destination is empty');
		}
		if (isset($context->aliases[$address])) {
			return $context->aliases[$address] === 'address' ? ['@' . $address, $not]
				: throw new InvalidArgumentException("\"$address\" is a port alias used as an address");
		}
		$literal = str_starts_with($address, '::') ? null : AliasConverter::address($address);
		if ($literal === null || IpLiteral::parse($literal)->version() !== ($family === 'inet' ? 4 : 6)) {
			throw new InvalidArgumentException(preg_match('/\A[A-Za-z0-9_]+\z/', $address) === 1 ? "it uses the alias \"$address\", which was not imported"
				: "the address \"$address\" cannot be used in an " . ($family === 'inet' ? 'IPv4' : 'IPv6') . ' rule');
		}
		return [$literal, $not];
	}

	private function ports(ImportContext $context, string $port, string $side, string $protocol): array {
		if ($port === '') {
			return [];
		}
		if (isset($context->aliases[$port])) {
			return $context->aliases[$port] === 'port' ? [$side . '_port_alias' => $port]
				: throw new InvalidArgumentException("\"$port\" is an address alias used as a port");
		}
		$bounds = [];
		foreach (preg_split('/[-:]/', $port) as $part) {
			$number = ctype_digit($part) ? (int)$part : getservbyname($part, $protocol === 'udp' ? 'udp' : 'tcp');
			if ($number === false || $number < 1 || $number > 65535) {
				throw new InvalidArgumentException("the port \"$port\" is unknown or its alias was not imported");
			}
			$bounds[] = $number;
		}
		[$first, $last] = [$bounds[0], $bounds[1] ?? $bounds[0]];
		if (count($bounds) > 2 || $last < $first) {
			throw new InvalidArgumentException("the port range \"$port\" is invalid");
		}
		if ($first === 1 && $last === 65535) {
			return [];
		}
		return [$side . '_port' => $first] + ($last === $first ? [] : [$side . '_port_end' => $last]);
	}

	/** Add one record to the saved policy if the native owners accept it, otherwise return why not. */
	private function append(ImportContext $context, array $record, bool $enabled, string $seed, array $origin): ?string {
		if ($this->count >= PolicyPreview::MAX_RULES) {
			return '2.0 holds at most ' . PolicyPreview::MAX_RULES . ' firewall rules';
		}
		$id = substr(hash('sha256', "freesense-import-1.2\0" . $seed), 0, 32);
		try {
			PolicyRule::fromRecord($record, $this->count + 1, id: $id);
		} catch (InvalidArgumentException | InvalidField $error) {
			return $error->getMessage();
		}
		$node = $context->element($this->section, 'rule');
		foreach (['id' => $id, 'enabled' => $enabled] + $record as $name => $value) {
			$node->setAttribute($name, match (true) {
				is_bool($value) => $value ? 'true' : 'false',
				is_array($value) => implode(',', $value),
				default => (string)$value,
			});
		}
		$this->origins[$id] = $origin;
		$this->pending[] = $node;
		$this->count++;
		return null;
	}
}
