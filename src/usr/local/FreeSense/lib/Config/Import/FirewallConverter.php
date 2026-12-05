<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\IcmpTypes;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\Shaper\ShaperReferences;
use FreeSense\Firewall\RuleOptions;
use FreeSense\Firewall\RuleSeparators;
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
		'labels', 'category', 'force_category', 'tag', 'tagged', 'nottagged', 'gateway', 'sched'];

	/** Options that advanced() converts, or that 1.2 ignores for the rule they are on. */
	private const array ADVANCED = ['os', 'tcpflags_any', 'tcpflags1', 'tcpflags2', 'allowopts', 'disablereplyto', 'nopfsync', 'dscp',
		'vlanprio', 'vlanprioset', 'max', 'max-src-nodes', 'max-src-states', 'statetimeout', 'source-track', 'nat', 'max-src-conn', 'max-src-conn-rate',
		'max-src-conn-rates', 'statepolicy', 'nosync'];

	/** Options that are on when they hold a value, and the actions 1.2 applies them to. */
	private const array UNSUPPORTED = [];
	/** The traffic shaper fields shaping() converts; `iptos` is what the 1.2 wizard wrote and 1.2 ignored. */
	private const array SHAPING = ['defaultqueue', 'ackqueue', 'dnpipe', 'pdnpipe', 'wizard', 'iptos'];

	/** The VLAN priority names of 1.2 and their numbers. */
	private const array PRIORITIES = ['bk' => 0, 'be' => 1, 'ee' => 2, 'ca' => 3, 'vi' => 4, 'vo' => 5, 'ic' => 6, 'nc' => 7];

	private const array ICMP = [
		'inet' => ['echorep' => 0, 'unreach' => 3, 'squench' => 4, 'redir' => 5, 'althost' => 6, 'echoreq' => 8, 'routeradv' => 9,
			'routersol' => 10, 'timex' => 11, 'paramprob' => 12, 'timereq' => 13, 'timerep' => 14, 'inforeq' => 15, 'inforep' => 16,
			'maskreq' => 17, 'maskrep' => 18],
		'inet6' => ['unreach' => 1, 'toobig' => 2, 'timex' => 3, 'paramprob' => 4, 'echoreq' => 128, 'echorep' => 129, 'groupqry' => 130,
			'listqry' => 130, 'grouprep' => 131, 'listenrep' => 131, 'groupterm' => 132, 'listendone' => 132, 'routersol' => 133,
			'routeradv' => 134, 'neighbrsol' => 135, 'neighbradv' => 136, 'redir' => 137, 'routrrenum' => 138],
	];

	private const array COLORS = ['bg-info' => 'info', 'bg-warning' => 'warning', 'bg-danger' => 'danger', 'bg-success' => 'success'];

	private int $count = 0;
	private ?DOMElement $section = null;
	/** @var list<DOMElement> rules added since the last successful compile */
	private array $pending = [];
	/** @var array<string,array{int,DOMElement}> 2.0 rule id => position in the 1.2 list and the 1.2 rule */
	private array $origins = [];

	public function sections(): array {
		return ['filter', 'ifgroups', 'interface_groups', 'firewall', 'rule_separators'];
	}

	public function convert(ImportContext $context): void {
		$this->count = 0;
		$this->section = null;
		$this->pending = [];
		foreach (['interface_groups', 'firewall', 'rule_separators'] as $foreign) {
			if ($context->section($foreign) !== null) {
				$context->unsupported("The section \"$foreign\" is not part of a 1.2 configuration and is not imported.");
			}
		}
		$this->groups($context);
		foreach ($context->section('filter') === null ? [] : ImportContext::children($context->section('filter')) as $child) {
			if ($child->tagName === 'bypassstaticroutes') {
				$context->targetSection('filter')->appendChild($context->target->importNode($child, true));
			} elseif ($child->tagName !== 'rule' && $child->tagName !== 'separator' && ImportContext::populated($child)) {
				$context->unsupported("The firewall setting \"{$child->tagName}\" is not imported.");
			}
		}
		// Even without a single rule the section records that this policy is the imported one.
		$this->section = $context->targetSection('firewall');
		foreach ($context->entries('filter/rule') as $index => $rule) {
			$this->rule($context, $rule, $index);
		}
		$this->verify($context);
		$this->unenforced($context);
		$this->separators($context);
	}

	/** 1.2 `filter/separator/<tab>/sepN`: `row` is the number of that tab's rules above the separator (as "frN"). */
	private function separators(ImportContext $context): void {
		$source = $context->section('filter/separator');
		if ($source === null) {
			return;
		}
		// The 1.2 rules of each tab in order, with the number of 2.0 rules each became.
		$tabs = [];
		$imported = [];
		foreach (ImportContext::children($this->section, 'rule') as $node) {
			$imported[$this->origins[$node->getAttribute('id')][0]] = ($imported[$this->origins[$node->getAttribute('id')][0]] ?? 0) + 1;
		}
		foreach ($context->entries('filter/rule') as $index => $rule) {
			$tab = ImportContext::text($rule, 'floating') === 'yes' ? 'floatingrules' : strtolower(ImportContext::text($rule, 'interface'));
			$tabs[$tab][] = $imported[$index + 1] ?? 0;
		}
		$rows = [];
		foreach (ImportContext::children($source) as $list) {
			$name = $list->tagName;
			$group = array_find(array_keys($context->groups), static fn(string|int $key): bool => strtolower((string)$key) === $name);
			$tab = match (true) {
				$name === 'floatingrules' => RuleSeparators::FLOATING,
				$group !== null => $context->groups[$group],
				default => $name,
			};
			foreach (ImportContext::children($list) as $separator) {
				$text = ImportContext::plain(ImportContext::text($separator, 'text'), 255);
				if ($text === '') {
					continue;
				}
				if (!RuleSeparators::validTab($tab) || count($rows) >= RuleSeparators::MAX) {
					$context->note("The separator \"$text\" of the rule tab \"$name\" is not carried over.");
					continue;
				}
				$above = preg_match('/([0-9]+)/', ImportContext::text($separator, 'row'), $match) === 1 ? (int)$match[1] : 0;
				$rows[] = ['id' => substr(hash('sha256', "freesense-import-1.2\0separator\0$name\0" . count($rows)), 0, 32), 'tab' => $tab,
					'color' => self::COLORS[ImportContext::text($separator, 'color')] ?? 'info', 'text' => $text,
					'position' => array_sum(array_slice($tabs[$name] ?? [], 0, $above))];
			}
		}
		if ($rows === []) {
			return;
		}
		$section = $context->targetSection('rule_separators');
		foreach ($rows as $row) {
			$node = $context->element($section, 'separator');
			foreach ($row as $key => $value) {
				$context->element($node, $key, (string)$value);
			}
		}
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
				$base['interface'] = $this->selector($context, $interface);
			}
			$reasons = $this->options($rule, $action);
			$families = match (ImportContext::text($rule, 'ipprotocol')) {
				'inet6' => ['inet6'], 'inet46' => ['inet', 'inet6'], default => ['inet'],
			};
			foreach ($families as $family) {
				$records[] = $this->record($context, $rule, $base, $family);
			}
			// 1.2 IPv4+IPv6 is one rule: keep it one rule when both halves are the same apart from the family (any, aliases, interface
			// selectors, no family specific ICMP types). A rule whose halves differ stays one rule per family, and the note says so.
			if (count($records) === 2) {
				$unfamilied = static fn(array $record): array => array_diff_key($record, ['family' => true]);
				if ($unfamilied($records[0]) === $unfamilied($records[1])) {
					$records = [$unfamilied($records[0]) + ['family' => PolicyRule::DUAL]];
				} else {
					$context->note("{$label} is stored as one IPv4 and one IPv6 rule: its addresses or ICMP types differ between the families.");
				}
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
		if ($reasons === []) {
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
			if (in_array($name, self::KNOWN, true) || in_array($name, self::ADVANCED, true) || in_array($name, self::SHAPING, true) || !ImportContext::populated($child)) {
				continue;
			}
			[$reason, $actions] = self::UNSUPPORTED[$name] ?? ["has the option \"$name\"", [$action]];
			if (in_array($action, $actions, true)) {
				$reasons[] = $reason;
			}
		}
		return array_values(array_unique($reasons));
	}

	/** The state options of a pass rule as 1.2 compiles them: what it leaves out of its PF line is not carried over. */
	private function stateOptions(ImportContext $context, DOMElement $rule, string $protocol): array {
		$text = static fn(string $name): string => ImportContext::text($rule, $name);
		$fields = [];
		// 1.2 writes SYN proxy and modulate state for TCP only; other protocols keep ordinary state.
		$type = ['sloppy state' => 'sloppy', 'synproxy state' => 'synproxy', 'modulate state' => 'modulate', 'none' => 'none'][$text('statetype')] ?? '';
		if ($type !== '' && ($protocol === 'tcp' || !in_array($type, ['synproxy', 'modulate'], true))) {
			$fields['state_type'] = $type;
		}
		if ($type === 'none') {
			// 1.2 writes no state options for a rule without state; its default pass out let the answers return.
			$context->note('The rule "' . ImportContext::plain($text('descr'), 80) . '" keeps no state: in 2.0 the answers to its traffic need a rule of their own.');
			return $fields;
		}
		if (ImportContext::has($rule, 'nopfsync')) {
			$fields['no_sync'] = true;
		}
		if (in_array($text('statepolicy'), RuleOptions::STATE_POLICIES, true)) {
			if (($fields['state_type'] ?? '') !== 'synproxy' || $text('statepolicy') !== 'if-bound') {
				$fields['state_policy'] = $text('statepolicy');
			}
		}
		$number = static function (string $name) use ($text): ?int {
			$value = $text($name);
			if ($value === '' || $value === '0') {
				return null;
			}
			return ctype_digit($value) ? (int)$value : throw new InvalidArgumentException("has the option \"$name\"");
		};
		$limits = ['max' => 'max_states', 'max-src-nodes' => 'max_src_nodes', 'max-src-states' => 'max_src_states', 'statetimeout' => 'state_timeout'];
		if (in_array($protocol, ['tcp', 'tcp/udp'], true)) {
			$limits['max-src-conn'] = 'max_src_conn';
			if ($number('max-src-conn-rate') !== null && $number('max-src-conn-rates') !== null) {
				$limits += ['max-src-conn-rate' => 'max_src_conn_rate', 'max-src-conn-rates' => 'max_src_conn_rate_seconds'];
			}
		}
		foreach ($limits as $name => $field) {
			if (($value = $number($name)) !== null) {
				$fields[$field] = $value;
			}
		}
		return $fields;
	}

	/** The advanced options of the rule as 1.2 puts them into its PF line: what it ignores there is not carried over. */
	private function advanced(ImportContext $context, DOMElement $rule, string $action, string $protocol): array {
		$fields = ImportContext::has($rule, 'nosync') ? ['no_config_sync' => true] : [];
		// NAT64: an empty source is the default gateway's interface. Anything the rule cannot express refuses it.
		if (ImportContext::has($rule, 'nat') && ImportContext::populated(ImportContext::children($rule, 'nat')[0])) {
			$source = ImportContext::text($rule, 'nat/source');
			$fields['nat64'] = match (true) {
				$source === '' => 'auto',
				preg_match('/\A(wan|lan|opt[0-9]+)ip\z/', $source, $match) === 1 => 'address:' . $match[1],
				default => (string)preg_replace('~/32\z~', '', $source),
			};
		}
		$text = static fn(string $name): string => ImportContext::text($rule, $name);
		if ($protocol === 'tcp') {
			if ($text('os') !== '') {
				$fields['os'] = $text('os');
			}
			if (ImportContext::has($rule, 'tcpflags_any')) {
				$fields['tcp_flags_any'] = true;
			} elseif ($text('tcpflags2') !== '') {
				$letters = static fn(string $list): string => implode('', array_map(static fn(string $flag): string => $flag[0] === 'c' ? 'W' : strtoupper($flag[0]),
					preg_split('/,/', $list, -1, PREG_SPLIT_NO_EMPTY)));
				$fields['tcp_flags'] = $letters($text('tcpflags1')) . '/' . $letters($text('tcpflags2'));
			}
		}
		if ($text('dscp') !== '') {
			$fields['dscp'] = $text('dscp');
		}
		foreach (['vlanprio' => 'vlan_prio', 'vlanprioset' => 'vlan_prio_set'] as $name => $field) {
			if ($text($name) !== '' && $text($name) !== 'none') {
				$fields[$field] = self::PRIORITIES[$text($name)] ?? throw new InvalidArgumentException("has the option \"$name\"");
			}
		}
		if (ImportContext::has($rule, 'allowopts') && in_array($action, ['pass', 'match'], true)) {
			$fields['allow_options'] = true;
		}
		if ($action !== 'pass') {
			return $fields;
		}
		if (ImportContext::has($rule, 'disablereplyto')) {
			$fields['disable_reply_to'] = true;
		}
		return $fields + $this->stateOptions($context, $rule, $protocol);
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

	/**
	 * Queues and limiters of the rule. A name the shaper conversion did not carry over is left out with a note: the rule keeps
	 * what it allows, only the shaping is gone.
	 */
	private function shaping(ImportContext $context, DOMElement $rule, array $record): array {
		$fields = ImportContext::text($rule, 'wizard') === 'yes' ? ['wizard' => true] : [];
		$queues = ShaperReferences::queueNames($context->target);
		$limiters = ShaperReferences::limiterKinds($context->target);
		$dropped = [];
		foreach (['defaultqueue' => $queues, 'ackqueue' => $queues, 'dnpipe' => $limiters, 'pdnpipe' => $limiters] as $field => $known) {
			$name = ImportContext::text($rule, $field);
			if ($name === '' || $name === 'none') continue;
			if (isset($known[$name])) $fields[$field] = $name;
			else $dropped[$name] = true;
		}
		if (isset($fields['ackqueue']) && (!isset($fields['defaultqueue']) || $fields['ackqueue'] === $fields['defaultqueue'])) unset($fields['ackqueue']);
		if (isset($fields['pdnpipe']) && (!isset($fields['dnpipe']) || $fields['pdnpipe'] === $fields['dnpipe']
			|| $limiters[$fields['pdnpipe']] !== $limiters[$fields['dnpipe']] || (($record['traffic'] ?? '') === 'floating' && $record['direction'] === 'any'))) {
			$dropped[$fields['pdnpipe']] = true;
			unset($fields['pdnpipe']);
		}
		if ($dropped !== []) {
			$context->note('The rule "' . ImportContext::plain(ImportContext::text($rule, 'descr'), 80) . '" no longer uses the queue or limiter '
				. implode(', ', array_map(strval(...), array_keys($dropped))) . ', which is not part of the imported shaper.');
		}
		return $fields;
	}

	private function record(ImportContext $context, DOMElement $rule, array $base, string $family): array {
		$source = ImportContext::children($rule, 'source')[0] ?? null;
		$destination = ImportContext::children($rule, 'destination')[0] ?? null;
		$protocol = strtolower(ImportContext::text($rule, 'protocol'));
		if ($protocol === '') {
			$protocol = ImportContext::text($source, 'port') . ImportContext::text($destination, 'port') === '' ? 'any' : 'tcp';
		}
		if (!in_array($protocol, PolicyRule::PROTOCOLS, true)) {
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
		if (in_array($protocol, PolicyRule::PORT_PROTOCOLS, true)) {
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
			if (isset($record['traffic']) && $record['direction'] === 'any') {
				throw new InvalidArgumentException('policy routing on a floating rule needs the direction in or out');
			}
			if (isset($context->gatewayGroups[$gateway])) {
				$record['gateway_group'] = $context->gatewayGroups[$gateway];
			} else {
				$record['gateway'] = $context->gateways[$gateway] ?? throw new InvalidArgumentException("its gateway \"$gateway\" was not imported");
			}
			$record['gateway_unavailable'] = ImportContext::has($context->section('system'), 'skip_rules_gw_down') ? 'skip' : 'fallback';
		}
		$schedule = ImportContext::text($rule, 'sched');
		if ($schedule !== '') {
			// 1.2 ran a rule naming a missing schedule all the time; that is not carried over either.
			if (!isset($context->schedules[$schedule])) {
				throw new InvalidArgumentException('has a schedule (it is never imported as an always active rule)');
			}
			$record['sched'] = $schedule;
		}
		if (ImportContext::has($rule, 'log')) {
			$record['log'] = true;
		}
		$record += $this->advanced($context, $rule, $record['action'], $protocol);
		$record += $this->shaping($context, $rule, $record);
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
			if ($network === 'pppoe' || $network === 'l2tp') {
				return $family === 'inet' ? ['clients:' . $network, $not]
					: throw new InvalidArgumentException('the ' . ($network === 'pppoe' ? 'PPPoE' : 'L2TP') . ' clients have IPv4 addresses only');
			}
			if (isset($context->groups[$network])) {
				return ['network:' . $context->groups[$network], $not];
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
		$association = ImportContext::text($origin[1], 'associated-rule-id');
		if ($association !== '') {
			$context->associations[$association] ??= $id;
		}
		$this->pending[] = $node;
		$this->count++;
		return null;
	}
}
