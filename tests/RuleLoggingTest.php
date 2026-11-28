<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\Activation\SavedCandidate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$preview = new PolicyPreview();
$base = ['action' => 'pass', 'source' => 'any', 'destination' => 'any', 'protocol' => 'tcp/udp'];
foreach (['inet', 'inet6'] as $family) {
	foreach (['pass', 'block'] as $action) {
		$rule = array_replace($base, ['action' => $action, 'family' => $family]);
		$plain = $preview->render([$rule], 'em0');
		$logged = $preview->render([$rule + ['log' => true]], 'em0');
		if (str_contains($plain, ' log ') || $preview->render([$rule + ['log' => false]], 'em0') !== $plain
			|| substr_count($logged, 'in log quick on em0 ' . $family) !== 2
			|| str_replace('in log quick', 'in quick', $logged) !== $plain) {
			throw new RuntimeException('The logging flag changed filtering or failed to cover every ingress match.');
		}
	}
}
foreach ([null, '', 'true', 0, 1] as $invalid) {
	try {
		$preview->render([$base + ['log' => $invalid]], 'em0');
	} catch (InvalidArgumentException) {
		continue;
	}
	throw new RuntimeException('A JSON logging flag must be a boolean.');
}
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces><firewall>'
	. '<rule id="' . str_repeat('b', 32) . '" enabled="true" action="block" log="true" source="any" destination="any"/>'
	. '</firewall></freesense>';
$candidate = SavedCandidate::fromDocument(ConfigurationDocument::parse($xml));
if ($candidate->input()['rules'][0]['log'] !== true || SavedCandidate::fromInput($candidate->ruleRevision, $candidate->natRevision,
	$candidate->input())->text !== $candidate->text) {
	throw new RuntimeException('Native logging did not survive saved generation replay.');
}
echo "Per-rule logging preserves policy decisions, strict flag typing and confirmed-generation replay.\n";
