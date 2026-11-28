<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleDescription;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function verifyDescription(bool $condition, string $message): void {
	if (!$condition) { throw new RuntimeException($message); }
}
function refusedDescription(callable $run): void {
	try { $run(); } catch (InvalidArgumentException) { return; }
	throw new LogicException('Expected refusal.');
}

$id = str_repeat('1', 32);
$base = ['action'=>'pass', 'source'=>'any', 'destination'=>'any'];
$max = str_repeat('é', 127) . '!';
foreach ([null, 17, "line\nbreak", "\u{202e}", "\xc3", $max . 'x'] as $invalid) {
	refusedDescription(fn() => PolicyRule::fromRecord($base + ['description'=>$invalid], 1));
}
foreach (['tracker', 'ridentifier', 'id'] as $key) {
	refusedDescription(fn() => PolicyRule::fromRecord($base + [$key=>$id], 1));
}
$empty = PolicyRule::fromRecord($base + ['description'=>''], 1, id:$id);
verifyDescription($empty->description === null && $empty->compiledRecord() === $base, 'Empty description altered old records.');
foreach (['Tromsø edge', $max, 'DNS "quoted" \\ $if', '  space  ', '<b>guest</b>'] as $text) {
	$rule = PolicyRule::fromRecord($base + ['description'=>$text], 1, id:$id);
	verifyDescription($rule->description?->text === $text && $rule->record()['description'] === $text, 'Changed full operator text.');
	preg_match('/\A label "(descr=[^"\\\\$]+)" ridentifier ([0-9]+)\z/u', $rule->description->suffix, $match);
	verifyDescription(isset($match[2]) && strlen($match[1]) <= 63 && (int)$match[2] === RuleDescription::tracker($id), 'Invalid native label or tracker.');
}
$long = str_repeat('a', 250);
verifyDescription(RuleDescription::fromFields(['description'=>$long])->suffix !== RuleDescription::fromFields(['description'=>$long . '!'])->suffix,
	'A change beyond the PF label limit must change the reviewed text.');
$anonymous = (new PolicyPreview())->render([$base + ['description'=>'Office']], 'em0');
verifyDescription(str_contains($anonymous, 'label "descr=Office"') && !str_contains($anonymous, 'ridentifier'), 'Unsaved preview invented an identity.');
refusedDescription(fn() => (new PolicyPreview())->render([$base + ['description'=>'', 'id'=>$id]], 'em0'));
$doc =
	ConfigurationDocument::parse(
	'<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces><firewall/></freesense>');
$section = $doc->getElementsByTagName('firewall')->item(0);
foreach ([
	['description'=>'Floating observer', 'traffic'=>'floating', 'action'=>'match', 'interfaces'=>'lan', 'direction'=>'in', 'tag'=>'Visiting'],
	['description'=>'Connect from visiting devices', 'tagged'=>'Visiting', 'protocol'=>'tcp/udp'],
	['description'=>'Local multicast', 'traffic'=>'local-in', 'interface'=>'lan', 'protocol'=>'udp', 'source'=>'link', 'destination'=>'224.0.0.251', 'destination_port'=>'5353'],
	['enabled'=>'false', 'description'=>'Deferred rule'],
	[],
] as $i=>$fields) {
	$node = $section->appendChild($doc->createElement('rule'));
	foreach ($fields + $base + ['id'=>str_repeat((string)($i+1), 32), 'enabled'=>'true'] as $key=>$value) {
		$node->setAttribute($key, $value);
	}
}
$draft = StoredPolicy::fromDocument($doc);
verifyDescription(count($draft['trackers']) === 4 && !isset($draft['trackers'][str_repeat('5', 32)]), 'Saved tracker map misidentified rules.');
$candidate = SavedCandidate::fromDocument($doc);
$input = $candidate->input();
$replay = SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $input);
verifyDescription($candidate->text === $replay->text && $input === $replay->input(), 'Native policy or immutable input differs on replay.');
verifyDescription(!isset($input['rules'][3]['id']) && $input['rules'][0]['id'] === $id, 'Existing undescribed journal shape changed.');
$lines = explode("\n", $candidate->text);
foreach ([0, 1, 2] as $index) {
	$row = $draft['rules'][$index];
	$identity = 'ridentifier ' . $draft['trackers'][$row['id']];
	$matching = array_filter($lines, static fn(string $line): bool => str_contains($line, 'label "descr=' . $row['description'] . '"'));
	verifyDescription($matching !== [] && array_all($matching, static fn(string $line): bool => str_contains($line, $identity)), 'Expanded rules lost their log identity.');
}
verifyDescription(str_contains($candidate->text, 'label "fs12_local_lan"') && !str_contains($candidate->text, 'descr=Deferred rule'),
	'Private link label or disabled-rule semantics changed.');
foreach ($lines as $line) {
	if (str_starts_with($line, 'pass out')) { verifyDescription(!str_contains($line, 'descr='), 'Shared egress attributed to one user rule.'); }
}
$malformed = $input;
unset($malformed['rules'][0]['id']);
refusedDescription(fn() => SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $malformed));
$malformed = $input;
$malformed['rules'][0]['id'] = 'invalid';
refusedDescription(fn() => SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision, $malformed));
// A reproducible collision in the 32-bit PF field must never create ambiguous log identities.
$colliders = ['000000000000000000000000000077bd', '000000000000000000000000000132e2'];
foreach ($colliders as $i=>$collision) { $section->getElementsByTagName('rule')->item($i)->setAttribute('id', $collision); }
try {
	StoredPolicy::fromDocument($doc);
	throw new LogicException('32-bit tracker collision accepted.');
} catch (InvalidField $error) {
	verifyDescription($error->field === 'description', 'Wrong collision field.');
}
echo "Descriptions, stable PF trackers, native byte budget, scoped expansion and journal validation passed.\n";
