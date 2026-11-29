<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * Rule options and list actions of 1.2: per source limits with the virusprot table, state types and state policy, rules
 * without state, match rules, policy routing refusals, rule separators, "No XMLRPC Sync" and the rule list extras.
 */

use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Diagnostics\PfTables;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleSeparators;
use FreeSense\Http\Firewall\RuleListView;
use FreeSense\Http\Firewall\RuleStatesForm;
use FreeSense\Http\FormError;
use FreeSense\System\Ha\SyncPayload;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function ruleCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$base = ['action' => 'pass', 'source' => '192.0.2.5', 'destination' => 'any', 'protocol' => 'tcp'];
$render = static fn(array ...$rules): string => (new PolicyPreview())->render($rules, 'em1');
$text = $render($base + ['max_src_conn' => 8, 'max_src_conn_rate' => 15, 'max_src_conn_rate_seconds' => 5]);
ruleCheck(str_contains($text, "block drop all\npass quick on lo0 all\nblock drop in quick from <virusprot> to any label \"fs:virusprot\"\n"),
	"The overload block precedes every permit:\n$text");
ruleCheck(str_contains($text, 'max-src-conn 8, max-src-conn-rate 15/5, overload <virusprot> flush global)'), $text);
ruleCheck(!str_contains($render($base + ['max_src_conn' => 8]), 'virusprot'), 'A connection limit alone blocks no host afterwards (1.2).');
ruleCheck(in_array('virusprot', FsFilterRuntime::EXTERNAL_TABLES, true), 'The table is filled by the kernel, not by the policy.');

ruleCheck(str_contains($render($base + ['state_type' => 'synproxy']), 'synproxy state (floating)'), 'SYN proxy needs floating states.');
ruleCheck(str_contains($render($base + ['state_type' => 'synproxy']), 'flags any tagged FS_LAN_PASS keep state (floating, sloppy)'),
	'The forwarded packets of a proxied connection start without a SYN.');
$none = $render(['action' => 'pass', 'source' => '192.0.2.5', 'destination' => 'any', 'state_type' => 'none'],
	['action' => 'pass', 'source' => '192.0.2.6', 'destination' => 'any']);
ruleCheck(str_contains($none, 'from 192.0.2.5 to any tag FS_LAN_PASS_NOSTATE no state') && str_contains($none, 'tagged FS_LAN_PASS_NOSTATE no state')
	&& str_contains($none, 'tagged FS_LAN_PASS keep state'), "Rules without state keep their own way out:\n$none");
ruleCheck(str_contains($render($base + ['state_policy' => 'if-bound']), 'keep state(if-bound)'), 'The rule keeps its own policy under a floating default.');
$match = $render(['action' => 'match', 'source' => 'any', 'destination' => 'any', 'vlan_prio_set' => 5], $base);
ruleCheck(str_contains($match, "match in on em1 inet from any to any set prio 5\npass in quick") && !str_contains($match, 'block drop in quick on em1'),
	"A match rule neither blocks nor ends the evaluation:\n$match");

foreach ([
	['max_src_conn' => 1, 'protocol' => 'udp'], ['max_src_conn_rate' => 3], ['max_src_conn_rate_seconds' => 3], ['state_type' => 'none', 'max_states' => 3],
	['state_type' => 'synproxy', 'state_policy' => 'if-bound'], ['state_type' => 'modulate', 'protocol' => 'udp'], ['state_policy' => 'both'],
	['action' => 'block', 'state_policy' => 'floating'], ['state_type' => 'synproxy', 'gateway' => 'gw1', 'gateway_unavailable' => 'skip'],
	['gateway_group' => str_repeat('a', 32), 'gateway_unavailable' => 'skip', 'traffic' => 'floating', 'direction' => 'any'],
	['nat64' => 'auto', 'family' => 'inet6', 'traffic' => 'floating', 'direction' => 'out', 'source' => 'any'],
] as $bad) {
	try {
		PolicyRule::fromRecord($bad + $base, 1);
		throw new LogicException('Accepted: ' . json_encode($bad));
	} catch (InvalidArgumentException | InvalidField) {
	}
}
// Policy routing on floating (one direction) and group rules, and NAT64 with them, is a valid rule now.
PolicyRule::fromRecord(['traffic' => 'floating', 'direction' => 'in', 'gateway_group' => str_repeat('a', 32), 'gateway_unavailable' => 'skip'] + $base, 1);
PolicyRule::fromRecord(['interface' => 'group:' . str_repeat('b', 32), 'gateway_group' => str_repeat('a', 32), 'gateway_unavailable' => 'skip'] + $base, 1);
PolicyRule::fromRecord(['traffic' => 'floating', 'direction' => 'in', 'nat64' => 'auto', 'family' => 'inet6', 'source' => 'any', 'destination' => 'any'] + $base, 1);

$dir = sys_get_temp_dir() . '/freesense-rules-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><blockbogons/></lan></interfaces></freesense>');
	$policy = new StoredPolicy($store);
	$rule = static fn(string $source, array $extra = []): array => ['enabled' => true, 'action' => 'pass', 'source' => $source, 'destination' => 'any'] + $extra;
	$policy->replace($policy->read()['revision'], [$rule('192.0.2.11', ['description' => 'One']), $rule('192.0.2.12', ['description' => 'Two']),
		$rule('192.0.2.13', ['no_config_sync' => true, 'description' => 'Twice']), $rule('192.0.2.14', ['description' => 'Twice'])]);
	$rules = static fn(): array => $policy->read()['rules'];
	$ids = array_column($rules(), 'id');
	$separator = static fn(string $text, int $position): array => ['id' => str_pad(dechex($position + 1), 32, '0'), 'tab' => 'lan', 'color' => 'info', 'text' => $text, 'position' => $position];
	$places = static fn(): array => array_column(RuleSeparators::rows($store->document()), 'position', 'text');
	$store->editDocument(static fn(DOMDocument $doc): array => RuleSeparators::replace($doc, RuleSeparators::draft($doc)['revision'],
		[$separator('Top', 0), $separator('Middle', 2), $separator('End', 4)]));
	$policy->replace($policy->read()['revision'], array_slice($rules(), 1));
	ruleCheck($places() === ['Top' => 0, 'Middle' => 1, 'End' => 3], 'A removed rule above moves the separators up: ' . json_encode($places()));
	$policy->replace($policy->read()['revision'], [$rule('192.0.2.20'), ...$rules()]);
	ruleCheck($places() === ['Top' => 1, 'Middle' => 2, 'End' => 4], 'A rule added to the top goes above the first separator: ' . json_encode($places()));
	$policy->replace($policy->read()['revision'], [...$rules(), $rule('192.0.2.21')]);
	ruleCheck($places()['End'] === 4, 'A rule added at the end goes below the last separator.');
	$reordered = $rules();
	[$reordered[1], $reordered[2]] = [$reordered[2], $reordered[1]];
	$before = $places();
	$policy->replace($policy->read()['revision'], $reordered);
	ruleCheck($places() === $before, 'A pure reorder leaves the separators.');
	ruleCheck(str_contains($store->read(), '<rule_separators><separator><id>'), 'Stored in their own section.');

	// "No XMLRPC Sync" keeps a rule off the wire.
	$payload = SyncPayload::build($store->document(), ['synchronizerules'], false)->json();
	ruleCheck(str_contains($payload, '192.0.2.14') && !str_contains($payload, '192.0.2.13'), 'A no-sync rule stays on this node.');

	// The list shows the automatic rows and the counters of described rules.
	$facts = new class implements FreeSense\System\Native\PfFacts {
		public array $rows = [];
		public function pfRules(): array { return $this->rows; }
		public function pfStatus(): array { return []; }
		public function pfTables(): array { return []; }
		public function pfTable(string $name): array { return []; }
		public function pfStates(?int $limit = null): array { return []; }
		public function pfLimits(): array { return []; }
		public function pfTimeouts(): array { return []; }
		public function pfInterfaces(?string $name = null): array { return []; }
		public function pfLabels(): array { return []; }
		public function pfSources(): array { return []; }
		public function pfQueues(): array { return []; }
		public function pfAnchors(): array { return []; }
		public function pfEthernet(): array { return []; }
	};
	$two = array_find($rules(), static fn(array $row): bool => ($row['description'] ?? '') === 'Two');
	$tracker = $policy->read()['trackers'][$two['id']];
	$row = ['rule' => "pass in quick on em0 label \"descr=Two\" ridentifier $tracker", 'evaluations' => 2, 'packets' => 3, 'bytes' => 100, 'states' => 1, 'state_creations' => 1];
	$facts->rows = [$row, $row];
	$view = RuleListView::read($store->document(), $rules(), null, $facts);
	ruleCheck($view['counters']->{$two['id']} === ['evaluations' => 4, 'packets' => 6, 'bytes' => 200, 'states' => 2, 'state_creations' => 2], 'Counters add up per rule.');
	ruleCheck($view['automatic']->lan === [['kind' => 'bogons']] && count($view['separators']) === 3, 'Automatic rows and separators.');
	ruleCheck(RuleListView::read($store->document(), [], ['opt1'], $facts)['separators'] === [], 'A scoped reader sees its tabs only.');

	// Kill states: by the label of the description, which must be the rule's own.
	$killed = [];
	$form = new RuleStatesForm(static function (string $label) use (&$killed): int { $killed[] = $label; return 3; });
	$allow = static function (DOMDocument $doc): null { return null; };
	ruleCheck($form->execute($store, ['id' => $two['id']], $allow)['killed'] === 3 && $killed === ['descr=Two'], 'States end by label.');
	$twice = array_find($rules(), static fn(array $row): bool => ($row['description'] ?? '') === 'Twice');
	try {
		$form->execute($store, ['id' => $twice['id']], $allow);
		throw new LogicException('A shared label ended states.');
	} catch (FormError) {
	}
	ruleCheck(count($killed) === 1, 'Nothing else was ended.');

	// The IPsec switches of System > Advanced > Firewall & NAT reach the policy.
	$ipsec = static fn(string $system): string => '<freesense format="2.0"><system>' . $system . '</system><interfaces><wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr>'
		. '<subnet>24</subnet></wan></interfaces><ipsec><phase1><ikeid>1</ikeid><interface>wan</interface><remote-gateway>203.0.113.7</remote-gateway></phase1>'
		. '<phase2><ikeid>1</ikeid><mode>transport</mode><protocol>esp</protocol></phase2></ipsec></freesense>';
	$floating = static fn(string $system): bool => FreeSense\Firewall\Automatic\IpsecPolicy::fromDocument(ConfigurationDocument::parse($ipsec($system)))?->floatingStates() ?? false;
	ruleCheck($floating('') && !$floating('<disable_auto_floating_states/>') && !$floating('<statepolicy>floating</statepolicy>'), 'IPsec floating states.');

	ruleCheck((new ReflectionClassConstant(PfTables::class, 'RUNTIME_TABLES'))->getValue() === ['sshguard', 'virusprot'], 'Diagnostics lists the runtime tables.');
	echo "Firewall rule options, separators and list actions behave as in 1.2.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
		$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	}
	rmdir($dir);
}
