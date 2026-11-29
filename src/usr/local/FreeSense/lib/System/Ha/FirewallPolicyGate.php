<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ApplyChanges;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\DefaultPolicy;
use FreeSense\Network\Routing\IpForwarding;
use FreeSense\Network\Routing\Ipv4Router;

/**
 * The activation engine behind {@see HaPolicyGate}: native check, load and readback, and the same refusal to drop the
 * WebUI permit as "Apply Changes". A received policy goes through nothing an operator's apply would not.
 */
final readonly class FirewallPolicyGate implements HaPolicyGate {
	public function __construct(private ConfigurationStore $store, private PolicyActivation $firewall) {}

	public static function standard(ConfigurationStore $store): self {
		return new self($store, PolicyActivation::forStore($store));
	}

	public function state(): array {
		$status = $this->firewall->status();
		$configured = $status['configured_sha256'];
		return ['clean' => $configured !== null && $configured === $status['active_sha256'],
			// A saved policy that does not compile is named by its text.
			'fingerprint' => $configured ?? 'invalid:' . hash('sha256', (string)$this->store->document()->saveXML()),
			'active' => $status['active_sha256'], 'previous' => $status['previous_sha256']];
	}

	public function activate(): array {
		$before = $this->firewall->status()['active_sha256'];
		$sha = $this->firewall->apply(null, static function (DOMDocument $document, SavedCandidate $next, ?SavedCandidate $prior): void {
			ApplyChanges::requireManagement($next, $prior);
		});
		$forwarding = new IpForwarding();
		if (!$forwarding->enabled() && DefaultPolicy::hasWan($this->store->document())) {
			(new Ipv4Router($this->firewall, $forwarding))->start();
		}
		return ['sha' => $sha, 'previous' => $sha === $before ? null : $this->firewall->status()['previous_sha256']];
	}

	public function rollback(string $sha, string $previous): void {
		$this->firewall->rollback($sha, $previous);
	}
}
