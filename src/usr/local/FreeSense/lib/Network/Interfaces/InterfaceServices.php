<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use Closure;
use FreeSense\System\CommandOutput;

/**
 * The services that bind interface addresses, brought up to date after an interface change (1.2 interface apply ran
 * services_dhcpd_configure(), services_unbound_configure() and the UPnP, IGMP proxy and SNMP restarts). Each command stops its service when it is disabled.
 */
final readonly class InterfaceServices {
	private const array SERVICES = ['DHCP server' => '/usr/local/sbin/freesense-dhcp4', 'DNS Resolver' => '/usr/local/sbin/freesense-resolver',
		'DNS Forwarder' => '/usr/local/sbin/freesense-dns-forwarder',
		'UPnP service' => '/usr/local/sbin/freesense-upnp', 'IGMP proxy' => '/usr/local/sbin/freesense-igmpproxy',
		'SNMP agent' => '/usr/local/sbin/freesense-snmp'];

	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/** @return list<string> one note for each service that did not take the change; one failure never stops the others */
	public function apply(): array {
		$notes = [];
		foreach (self::SERVICES as $name => $program) {
			if (($this->command)([$program, 'apply'])->exitCode !== 0) {
				$notes[] = "The $name did not restart for the new interface settings.";
			}
		}
		return $notes;
	}
}
