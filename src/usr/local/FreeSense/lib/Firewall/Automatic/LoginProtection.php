<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Activation\PolicyPreview;
use DOMDocument;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\ProgramAvailability;
use FreeSense\System\RestApi\RestApiListeners;
use InvalidArgumentException;

/**
 * Login protection (System > Advanced > Admin Access): the two pinned block rules that keep addresses sshguard has listed away
 * from the Secure Shell port and from the WebUI port (1.2 filter.inc, PFCONFIG_FILTER_LOCKOUT_SSH and _GUI). They sit right
 * after the loopback pass, before every permit, so an anti-lockout or user pass cannot let a blocked address through.
 *
 * The `<sshguard>` table is externally owned: sshguard adds and expires its members through `pfctl -t sshguard`, the rules
 * only reference it, and the engine only creates it empty after a load (CREATE_TABLE), never loads, flushes or removes it and
 * leaves it out of its table drift check (FsFilterRuntime::EXTERNAL_TABLES). The rules are part of the policy only when
 * sshguard is installed, so an appliance without the package compiles the same policy as before.
 */
final readonly class LoginProtection {
	public const string TABLE = 'sshguard';
	/**
	 * pfctl arguments that create the table without touching its members. A table that rules only reference is inactive:
	 * sshguard's backend then fails with "Table does not exist" and stops blocking (1.2 declared it `persist`).
	 */
	public const array CREATE_TABLE = ['-t', self::TABLE, '-T', 'add'];

	/** @param array{ssh:int,gui:list<int>} $input */
	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc, ?ProgramAvailability $programs = null): ?self {
		if (($programs ?? new ProgramAvailability())->missing(['sshguard', 'sshguard-pf']) !== []) return null;
		$stored = AdminAccessConfig::stored($doc);
		// Enabled REST API listener ports are protected like the WebUI port (1.2).
		$listeners = array_column(array_filter(RestApiListeners::served($doc), static fn($listener): bool => $listener->enable && $listener->port >= 1
			&& $listener->port <= 65535), 'port');
		return self::fromInput(['ssh' => (int)$stored['sshport'], 'gui' => [AdminAccessConfig::listenerPort($doc), ...array_slice($listeners, 0, RestApiListeners::MAX + 1)]]);
	}

	public static function fromInput(mixed $input): self {
		$port = static fn(mixed $value): bool => is_int($value) && $value >= 1 && $value <= 65535;
		if (!is_array($input) || array_keys($input) !== ['ssh', 'gui'] || !$port($input['ssh']) || !is_array($input['gui']) || $input['gui'] === []
			|| !array_is_list($input['gui']) || count($input['gui']) > 2 + RestApiListeners::MAX || array_filter($input['gui'], static fn(mixed $p): bool => !$port($p)) !== []) {
			throw new InvalidArgumentException('Invalid login protection ports.');
		}
		$gui = array_values(array_unique($input['gui']));
		sort($gui);
		return new self(['ssh' => $input['ssh'], 'gui' => $gui]);
	}

	public function render(DefaultRuleLogging $logging): string {
		$log = $logging->block ? ' log' : '';
		$gui = count($this->input['gui']) === 1 ? (string)$this->input['gui'][0] : '{ ' . implode(' ', $this->input['gui']) . ' }';
		return "block drop in$log quick proto tcp from <" . self::TABLE . "> to (self) port {$this->input['ssh']} label \"fs:sshguard\"\n"
			. "block drop in$log quick proto tcp from <" . self::TABLE . "> to (self) port $gui label \"fs:sshguard-gui\"\n";
	}

	/** The policy text with the block rules inserted right after the loopback pass. */
	public function insertInto(string $filter, DefaultRuleLogging $logging): string {
		$marker = PolicyPreview::LOOPBACK . "\n";
		$at = strpos($filter, $marker);
		if ($at === false) throw new InvalidArgumentException('The policy lacks the loopback pass that login protection follows.');
		$at += strlen($marker);
		return substr($filter, 0, $at) . $this->render($logging) . substr($filter, $at);
	}
}
