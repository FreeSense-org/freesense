<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\FirewallRecovery;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\FsFirewallBackend;
use FreeSense\Firewall\Activation\FsFilterFingerprint;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

require __DIR__ . '/fixtures/TestPacketFilter.php';

$dir = sys_get_temp_dir() . '/freesense-activation-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$config = new ConfigurationStore($dir);
	$config->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces></freesense>');
	$rules = new StoredPolicy($config);
	$kernel = new TestPacketFilter();
	$journal = new ActivationJournal($dir);
	$service = new PolicyActivation($config, $journal, $kernel);
	$menu = new FirewallRecovery($service);
	$unexpected = static fn(string $prompt): never => throw new LogicException('Unexpected confirmation prompt.');
	verifyActivation(str_contains($menu->open($unexpected), 'No policy has been confirmed'), 'Fresh console advertised an invalid recovery.');
	$digest = static fn(): string => hash('sha256', SavedCandidate::fromDocument($config->document())->text);
	$initial = $digest();
	$entry = ['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.2', 'destination' => 'any'];
	rejectActivation(fn() => $service->apply(str_repeat('0', 64)), DomainException::class);
	rejectActivation(fn() => $service->recover(), DomainException::class);
	$kernel->native = $kernel->nativeForText("foreign\n");
	rejectActivation(fn() => $service->apply($initial), DomainException::class);
	$kernel->reset();
	foreach (['before', 'before enable'] as $fault) {
		$kernel->fault = $fault;
		rejectActivation(fn() => $fault === 'before' ? $service->apply($initial) : $service->recover(), Error::class);
		verifyActivation($service->status()['pending_sha256'] === $initial && $service->status()['active_sha256'] === null,
			'Unconfirmed bootstrap was reported as active.');
		rejectActivation(fn() => $service->withConfirmed($initial, fn() => false), ActivationConflict::class);
		rejectActivation(fn() => $service->withActive(fn() => false), ActivationConflict::class);
		rejectActivation(fn() => $service->withActive(fn() => false, static fn() => throw new UnexpectedValueException('Revoked grant.')),
			UnexpectedValueException::class);
	}
	$kernel->fault = '';
	verifyActivation($service->recover() === $initial && $service->status()['active_sha256'] === $initial, 'Bootstrap recovery failed.');
	$loads = $kernel->loads;
	$journalPath = $dir . '/firewall-generations.json';
	$journalBytes = file_get_contents($journalPath);
	$stamp = filemtime($journalPath);
	$record = $journal->read();
	verifyActivation($journal->read()['current']['candidate'] === $record['current']['candidate'],
		'Repeated polling rebuilt the immutable confirmed candidate.');
	$record['current']['sha256'] = str_repeat('a', 64);
	verifyActivation($journal->read()['current']['sha256'] === $initial, 'A consumer mutated the saved generation.');
	$altered = preg_replace('/"sha256":"[0-9a-f]{64}"/', '"sha256":"' . str_repeat('0', 64) . '"', $journalBytes, 1, $matches);
	verifyActivation($matches === 1 && strlen($altered) === strlen($journalBytes), 'Expected a same-length changed journal.');
	file_put_contents($journalPath, $altered);
	touch($journalPath, $stamp);
	rejectActivation(fn() => $journal->read(), RuntimeException::class);
	file_put_contents($journalPath, $journalBytes);
	verifyActivation($journal->read()['current']['sha256'] === $initial, 'A restored generation was not recognized.');
	chmod($journalPath, 0644);
	clearstatcache(true, $journalPath);
	rejectActivation(fn() => $journal->read(), RuntimeException::class);
	chmod($journalPath, 0600);
	clearstatcache(true, $journalPath);
	$inode = fileinode($journalPath);
	verifyActivation((fileperms($journalPath) & 0777) === 0600, 'Journal permissions exposed policy data.');
	$service->apply($initial);
	clearstatcache();
	verifyActivation($loads === $kernel->loads && fileinode($journalPath) === $inode, 'Equivalent apply wrote state.');

	$rules->replace($rules->read()['revision'], [$entry]);
	$allowed = $digest();
	$kernel->fault = 'refuse';
	$count = $kernel->preparations;
	rejectActivation(fn() => $service->apply($allowed), RuntimeException::class);
	verifyActivation($kernel->preparations === $count + 1, 'Applying a candidate must prepare it only once.');
	verifyActivation($service->status()['active_sha256'] === $initial && $service->status()['pending_sha256'] === null,
		'Atomic refusal lost the last confirmed generation.');
	$kernel->fault = 'after';
	rejectActivation(fn() => $service->apply($allowed), Error::class);
	$loads = $kernel->loads;
	$kernel->fault = '';
	$service = new PolicyActivation($config, new ActivationJournal($dir), $kernel);
	verifyActivation($service->recover() === $allowed && $kernel->loads === $loads, 'Recovery redundantly loaded a confirmed kernel candidate.');
	verifyActivation($service->status()['previous_sha256'] === $initial, 'Missing rollback generation.');
	$xml = $config->read();
	rejectActivation(fn() => $service->rollback($initial), DomainException::class);
	rejectActivation(fn() => $service->rollback($allowed, $allowed), DomainException::class);
	$menu = new FirewallRecovery($service);
	foreach (['', null, 'yes', 'RECOVER'] as $answer) {
		$message = $menu->open(static function (string $prompt) use ($answer, $initial, $allowed): ?string {
			verifyActivation(str_contains($prompt, substr($initial, 0, 16)) && str_contains($prompt, substr($allowed, 0, 16))
				&& str_contains($prompt, 'Type ROLLBACK'), 'The console did not identify both generations.');
			return $answer;
		});
		verifyActivation(str_contains($message, 'cancelled') && $kernel->loads === $loads, 'Cancellation changed native state.');
	}
	verifyActivation(str_contains($menu->open(static fn(string $prompt): string => 'ROLLBACK'), substr($initial, 0, 16))
		&& $service->status()['active_sha256'] === $initial && $config->read() === $xml, 'Console rollback changed the draft or loaded another generation.');
	$kernel->reset();
	rejectActivation(fn() => $service->recover($allowed), DomainException::class);
	verifyActivation(str_contains($menu->open(static fn(string $prompt): string => str_contains($prompt, 'Type RECOVER') ? 'RECOVER' : ''), substr($initial, 0, 16))
		&& $service->status()['active_sha256'] === $initial && $service->status()['configured_sha256'] === $allowed,
		'Reboot recovery used an unconfirmed saved draft.');
	$confirmed = $service->withConfirmed($initial, function (DOMDocument $document, SavedCandidate $saved) use ($allowed, $dir): string {
		$other = fopen($dir . '/config.lock', 'r+');
		try {
			verifyActivation(!flock($other, LOCK_EX | LOCK_NB), 'Dependent operation ran outside the configuration lock.');
			verifyActivation(hash('sha256', SavedCandidate::fromDocument($document)->text) === $allowed,
				'The dependent operation did not receive the current saved document.');
			return hash('sha256', $saved->text);
		} finally {
			fclose($other);
		}
	});
	verifyActivation($service->withActive(static fn($doc, $candidate) => hash('sha256', $candidate->text)) === $initial,
		'Lease observations require the actual confirmed generation.');
	verifyActivation($confirmed === $initial, 'Dependent operation received the draft instead of the confirmed candidate.');
	rejectActivation(fn() => $service->withConfirmed($allowed, fn() => false), ActivationConflict::class);
	$kernel->native = $kernel->nativeForText("external\n");
	verifyActivation(str_contains($menu->open($unexpected), 'PF differs'), 'Unknown native rules prompted a mutation.');
	$loads = $kernel->loads;
	rejectActivation(fn() => $service->apply($allowed), DomainException::class);
	rejectActivation(fn() => $service->recover(), DomainException::class);
	rejectActivation(fn() => $service->withConfirmed($initial, fn() => false), ActivationConflict::class);
	rejectActivation(fn() => $service->withActive(fn() => false), ActivationConflict::class);
	verifyActivation($service->status()['active_sha256'] === null && $kernel->loads === $loads, 'Unknown PF rules were overwritten or misreported.');

	$journalBytes = file_get_contents($journalPath);
	$tampered = json_decode($journalBytes, true, flags: JSON_THROW_ON_ERROR);
	$tampered['current']['input']['lan'] = 'em9';
	file_put_contents($journalPath, json_encode($tampered, JSON_THROW_ON_ERROR));
	rejectActivation(fn() => $service->recover(), RuntimeException::class);
	verifyActivation($kernel->loads === $loads, 'Corrupt journal reached a native mutation.');

	// Captured layout of this fresh install's original journal, independent of the current saved config.
	$deny = "block drop all\npass quick on lo0 all\n";
	$translation = "nat on em2 inet from 198.51.100.0/24 to any -> (em2) port 1024:65535\n";
	$pass = "pass in quick on em1 inet from 198.51.100.7 to any tag FS_LAN_PASS keep state (floating)\n"
		. "pass out quick inet all tagged FS_LAN_PASS keep state (floating)\n";
	$record = static fn(string $text): array => ['sha256' => hash('sha256', $text),
		'rules' => str_repeat('1', 64), 'nat' => str_repeat('2', 64), 'text' => $text, 'native' => $kernel->nativeForText($text)];
	foreach ([$deny, $translation . $deny, $translation . $deny . $pass] as $text) {
		$kernel->reset();
		$target = $record($text);
		$original = ['format' => 1, 'current' => null, 'previous' => null,
			'pending' => ['before' => $kernel->native, 'target' => $target, 'operation' => 'apply']];
		file_put_contents($journalPath, json_encode($original, JSON_THROW_ON_ERROR));
		$service = new PolicyActivation($config, new ActivationJournal($dir), $kernel);
		if (str_contains($text, 'FS_LAN_PASS')) {
			$loads = $kernel->loads;
			rejectActivation(fn() => $service->recover(), DomainException::class);
			verifyActivation($kernel->loads === $loads, 'Original LAN pass recovered onto a different assignment.');
			$config->save('<freesense format="2.0"><interfaces><lan><enable/><if>em1</if></lan></interfaces></freesense>');
		}
		verifyActivation($service->recover() === $target['sha256'] && $kernel->native === $target['native'],
			'Original journal recovery did not reproduce the recorded candidate.');
		$migrated = json_decode(file_get_contents($journalPath), true, flags: JSON_THROW_ON_ERROR);
		verifyActivation($migrated['format'] === 3 && isset($migrated['current']['input']) && !isset($migrated['current']['text']),
			'An original journal write failed to persist typed compiler input.');
		$migrated['format'] = 2;
		file_put_contents($journalPath, json_encode($migrated, JSON_THROW_ON_ERROR));
		verifyActivation($journal->read()['current']['candidate']->text === $text, 'Typed format 2 replay changed the old bytes.');
	}
	$previous = $record($deny);
	$current = $record($translation . $deny . $pass);
	file_put_contents($journalPath, json_encode(['format' => 1, 'current' => $current, 'previous' => $previous,
		'pending' => null], JSON_THROW_ON_ERROR));
	$kernel->native = $current['native'];
	$service = new PolicyActivation($config, new ActivationJournal($dir), $kernel);
	$binding = $service->withConfirmed($current['sha256'], static fn(DOMDocument $doc, SavedCandidate $policy): array =>
		[$policy->lanDevice, $policy->translation?->device, $policy->translation?->network]);
	verifyActivation($binding === ['em1', 'em2', '198.51.100.0/24'], 'Original confirmed NAT bindings did not survive.');
	verifyActivation($service->rollback($current['sha256']) === $previous['sha256'], 'Original journal rollback failed.');
	verifyActivation($service->withConfirmed($previous['sha256'], static fn($doc, SavedCandidate $policy): bool =>
		$policy->lanDevice === null) === true, 'A historical deny-only LAN binding was invented.');

	$invalid = $record($deny . "pass out quick all\n");
	file_put_contents($journalPath, json_encode(['format' => 1, 'current' => $invalid, 'previous' => null,
		'pending' => null], JSON_THROW_ON_ERROR));
	$loads = $kernel->loads;
	rejectActivation(fn() => $service->recover(), RuntimeException::class);
	verifyActivation($kernel->loads === $loads, 'An unsupported old journal reached the kernel.');

	$address = '192.0.2.18';
	$input = ['lan' => 'em0', 'rules' => [['action' => 'pass', 'source' => &$address, 'destination' => 'any']], 'nat' => null];
	$typed = SavedCandidate::fromInput($current['rules'], $current['nat'], $input);
	$address = 'invalid-after-validation';
	verifyActivation($typed->rules[0]['source'] === '192.0.2.18' && str_contains($typed->text, 'from 192.0.2.18 '),
		'An external PHP reference altered a validated candidate.');
	rejectActivation(fn() => SavedCandidate::fromInput($current['rules'], $current['nat'], $input), InvalidArgumentException::class);
	rejectActivation(fn() => SavedCandidate::fromInput($current['rules'], $current['nat'], ['text' => $deny]),
		InvalidArgumentException::class);

	// Two immutable snapshots share exactly the same rules and differ only in membership.
	unlink($journalPath);
	$kernel->reset();
	$fixture = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces>'
		. '<aliases><alias><name>OfficeHosts</name><member>192.0.2.11</member></alias></aliases>'
		. '<firewall><rule id="11111111111111111111111111111111" enabled="true" action="pass" source="@OfficeHosts" destination="any"/></firewall></freesense>';
	$config->save($fixture);
	$first = $service->apply($digest());
	$before = $kernel->native;
	$table = array_key_first($before['tables']);
	$config->save(str_replace('192.0.2.11', '192.0.2.12', $fixture));
	$second = $digest();
	$kernel->fault = 'before';
	rejectActivation(fn() => $service->apply($second), Error::class);
	$pending = file_get_contents($journalPath);
	$mutable = json_decode($pending, true, flags: JSON_THROW_ON_ERROR);
	foreach (['flags', 'members', 'extra', 'previous', 'format'] as $fault) {
		$bad = $mutable;
		match ($fault) {
			'flags' => $bad['current']['native']['tables'][$table]['flags'] = 'cpa-r--',
			'members' => $bad['current']['native']['tables'][$table]['members_sha256'] = str_repeat('0', 64),
			'extra' => $bad['current']['native']['unknown'] = [],
			'previous' => $bad['pending']['before']['tables'][$table]['members_sha256'] = str_repeat('b', 64),
			'format' => $bad['format'] = 2,
		};
		file_put_contents($journalPath, json_encode($bad, JSON_THROW_ON_ERROR));
		rejectActivation(fn() => $service->recover(), RuntimeException::class);
	}
	file_put_contents($journalPath, $pending);
	$kernel->fault = '';
	$kernel->native['tables'][$table]['flags'] = 'cpa-r--';
	rejectActivation(fn() => $service->recover(), DomainException::class);
	$kernel->native['tables'][$table]['flags'] = 'c-air--';
	$kernel->native['tables'][$table]['members_sha256'] = str_repeat('0', 64);
	rejectActivation(fn() => $service->recover(), DomainException::class);
	$kernel->native = $before;
	$kernel->native['tables'][$table]['flags'] = 'c-air--';
	verifyActivation($service->recover() === $second && $service->status()['active_sha256'] === $second
		&& $kernel->native['filter_sha256'] === $before['filter_sha256'] && $kernel->native['tables'] !== $before['tables'],
		'An interrupted member-only update did not recover from the exact inactive predecessor.');
	verifyActivation($service->rollback($second) === $first && $kernel->native === $before, 'Historical membership was not restored.');
	$kernel->native['tables'][$table]['members_sha256'] = str_repeat('c', 64);
	rejectActivation(fn() => $service->withActive(fn() => true), ActivationConflict::class);
	rejectActivation(fn() => $service->apply($second), DomainException::class);
	verifyActivation($service->status()['active_sha256'] === null, 'A membership mismatch authorized confirmed consumers.');
} finally {
	foreach (array_diff(scandir($dir), ['.', '..']) as $name) {
		unlink($dir . '/' . $name);
	}
	rmdir($dir);
}
echo "Firewall activation, native preconditions, crash recovery and scoped rollback passed.\n";
