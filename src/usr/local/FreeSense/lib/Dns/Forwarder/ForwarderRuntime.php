<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns\Forwarder;

use Closure;
use DOMDocument;
use FreeSense\System\CommandOutput;
use FreeSense\System\GeneralApply;
use FreeSense\System\GeneralSettings;
use Throwable;

/**
 * What 1.2's "Apply Changes" of the DNS Forwarder did: (re)start or stop dnsmasq, rewrite resolv.conf because the firewall
 * resolves through it, and restart the DHCP server so clients get the right DNS server.
 */
final readonly class ForwarderRuntime {
	/** @param ?Closure(DOMDocument):list<string> $follow @return list<string> notes */
	public function __construct(private ?ForwarderService $service = null, private ?Closure $follow = null) {}

	public function service(): ForwarderService {
		return $this->service ?? ForwarderService::standard();
	}

	/** @return array{state:string,message:string} */
	public function apply(DOMDocument $document): array {
		$state = $this->service()->apply($document);
		$notes = $this->follow !== null ? ($this->follow)($document) : self::dependents($document);
		return ['state' => $state, 'message' => implode(' ', [$state === 'running' ? 'The changes have been applied successfully.'
			: 'The DNS Forwarder is stopped.', ...$notes])];
	}

	/** @return list<string> */
	private static function dependents(DOMDocument $document): array {
		$notes = [];
		try {
			if (!(new GeneralApply())->resolverFile($document, GeneralSettings::fromDocument($document))->ok) {
				$notes[] = 'The firewall\'s resolver configuration could not be written.';
			}
		} catch (Throwable) {
			$notes[] = 'The firewall\'s resolver configuration could not be written.';
		}
		try {
			if (CommandOutput::read(['/usr/local/sbin/freesense-dhcp4', 'apply'], 8192)->exitCode !== 0) {
				$notes[] = 'The DHCP server did not restart.';
			}
		} catch (Throwable) {
			$notes[] = 'The DHCP server did not restart.';
		}
		return $notes;
	}
}
