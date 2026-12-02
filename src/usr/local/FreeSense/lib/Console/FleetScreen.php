<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\NodeJoin;
use FreeSense\Packages\Fleet\Status;

/** Physical-console enrollment and local recovery using the same operations as Central Management. */
final readonly class FleetScreen {
	public function __construct(private ConfigurationStore $store, private Status $fleet, private ConsoleText $text = new ConsoleText()) {}

	private function command(string $name, #[\SensitiveParameter] array $fields = []): array {
		return $this->store->editDocument(fn(DOMDocument $doc): array => $this->fleet->execute($name, $fields, $doc));
	}

	public function run(Closure $ask, Closure $hidden): string {
		$t = $this->text;
		$status = $this->fleet->values();
		$state = $status['state'];
		// The words the operator types stay English; only the connecting word is translated.
		$action = match ($state) {
			'not enrolled', 'seed ready' => 'JOIN',
			'awaiting approval' => $t->t('{first}, {second} or {third}', ['first' => 'RESUME', 'second' => 'CANCEL', 'third' => 'DISCARD']),
			'completing' => $t->t('{first} or {second}', ['first' => 'RESUME', 'second' => 'DISCARD']),
			'enrolled' => 'LEAVE',
			default => '',
		};
		$description = $t->t('Fleet: {state}.', ['state' => $this->state($state)]);
		if (isset($status['controller'])) $description .= "\n" . $t->t('Controller: {controller}', ['controller' => $status['controller']]);
		if (isset($status['role'])) $description .= "\n" . $t->t('Role: {role}', ['role' => $status['role']]);
		if (isset($status['code'])) $description .= "\n" . $t->t('Compare this number with the controller operator: {code}', ['code' => $status['code']]);
		if ($action === '') return $description;
		$choice = $ask($description . "\n" . $t->t('Enter {action}, or press Enter to go back.', ['action' => $action]));
		if ($choice === 'JOIN' && in_array($state, ['not enrolled','seed ready'], true)) {
			$fields = [];
			if ($state === 'not enrolled') {
				$link = $hidden($t->t('Paste the invitation link (hidden).'));
				if (!is_string($link) || $link === '') return $t->t('Join cancelled.');
				$summary = NodeJoin::check($link);
				$fields['invitation'] = $link;
				$controller = $summary['controller'] . "\n" . $t->t('Certificate SHA-256: {fingerprint}', ['fingerprint' => $summary['fingerprint']]);
			} else {
				$controller = $status['controller'];
			}
			if (($status['mode'] ?? 'attended') !== 'unattended') {
				$key = $hidden($t->t('Enter the separately delivered join key or Factory PIN (hidden).'));
				if (!is_string($key) || $key === '') return $t->t('Join cancelled.');
				$fields['join_key'] = $key;
			}
			$role = $ask($t->t('Controller: {controller}', ['controller' => $controller]) . "\n"
				. $t->t('Type {monitor} for read-only access or {managed} to permit configuration changes.', ['monitor' => 'MONITOR', 'managed' => 'MANAGED']));
			if (!in_array($role, ['MONITOR','MANAGED'], true)) return $t->t('Join cancelled.');
			$fields['managed'] = $role === 'MANAGED';
			$result = $this->command('join', $fields);
			return isset($result['code']) ? $t->t('Fleet: {state}. Compare this number with the controller operator: {code}', ['state' => $this->state($result['state']), 'code' => $result['code']])
				: $t->t('Fleet: {state}.', ['state' => $this->state($result['state'])]);
		}
		if ($choice === 'RESUME' && in_array($state, ['awaiting approval','completing'], true)) {
			$result = $this->command('resume');
			if ($result['settle'] ?? false) $this->command('resume');
			return $t->t('Fleet: {state}.', ['state' => $this->state($this->fleet->values()['state'])]);
		}
		$confirmation = match (true) {
			$choice === 'CANCEL' && $state === 'awaiting approval' => 'CANCEL REQUEST',
			$choice === 'DISCARD' && in_array($state, ['awaiting approval','completing'], true) => 'DISCARD LOCAL INVITATION',
			$choice === 'LEAVE' && $state === 'enrolled' => 'LEAVE FLEET',
			default => null,
		};
		if ($confirmation !== null && $ask($t->t('Type {word} to confirm.', ['word' => $confirmation])) === $confirmation) {
			$this->command(strtolower($choice));
			return $t->t('Fleet: {state}.', ['state' => $this->state($this->fleet->values()['state'])]);
		}
		return $description;
	}

	/** The state word of the Fleet package as the operator reads it; the typed words around it stay English. */
	private function state(string $state): string {
		return match ($state) {
			'enrolled' => $this->text->t('enrolled'),
			'not enrolled' => $this->text->t('not enrolled'),
			'seed ready' => $this->text->t('seed ready'),
			'awaiting approval' => $this->text->t('awaiting approval'),
			'completing' => $this->text->t('completing'),
			'needs attention' => $this->text->t('needs attention'),
			default => $state,
		};
	}
}
