<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

use Closure;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Fleet\MonitorAccess;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SetupGuide\SetupGuideMarker;
use Throwable;

/**
 * First boot of a cloud instance, before the System's own configuration service runs: it saves the configuration, leaves
 * the markers that service acts on (accounts), and hands over what is not applied from the configuration at boot (host
 * name, time zone, the secure shell service files). Once per instance; a later run only adds keys that arrived late.
 */
final readonly class CloudProvisioning {
	/**
	 * @param Closure(string):void $system applies host name, time zone and secure shell files from the saved XML
	 */
	public function __construct(private ConfigurationStore $store, private Closure $system, private string $fleetDirectory = '/cf/conf/fleet') {}

	/**
	 * @param list<array{name:string,mac:string}> $detected the network cards of this machine
	 * @return array{state:'applied'|'keys'|'unchanged',message:string,notes:list<string>}
	 * @throws InvalidMetadata|CloudRefused nothing was changed
	 */
	public function run(CloudMetadata $data, array $detected): array {
		$fresh = !is_file($this->store->directory . '/config.xml');
		$this->store->initialize();
		$current = $this->store->read();
		if (CloudConfiguration::instanceId($current) === $data->instanceId) {
			$next = CloudConfiguration::lateKeys($current, $data->sshKeys);
			if ($next === null) {
				return ['state' => 'unchanged', 'message' => 'This cloud instance is already set up.', 'notes' => []];
			}
			$this->save($current, $next);
			return ['state' => 'keys', 'message' => 'Added the SSH keys of this cloud instance.', 'notes' => []];
		}
		try {
			$result = CloudConfiguration::apply($current, $data, RoleAssignment::assign($data->interfaces, $detected, $data->roles));
		} catch (Throwable $refusal) {
			// The configuration service finds a configuration and would take it for an old one: the machine is still unconfigured.
			if ($fresh) {
				(new SetupGuideMarker($this->store->directory))->mark();
			}
			throw $refusal;
		}
		$this->save($current, $result['xml']);
		$this->fleetSeed($data);
		return ['state' => 'applied', 'message' => 'Set up this cloud instance.', 'notes' => $result['notes']];
	}

	private function save(string $expected, string $next): void {
		$this->store->update(static function (string $current) use ($expected, $next): string {
			if ($current !== $expected) {
				throw new CloudRefused('The configuration changed while the cloud instance was set up.');
			}
			return $next;
		});
		// The configuration service synchronizes the system accounts once when it finds this marker.
		PrivateFile::replace($this->store->directory . '/restore-pending', "cloud\n");
		($this->system)($next);
	}

	private function fleetSeed(CloudMetadata $data): void {
		if ($data->fleetSeed === null) return;
		(new PrivateServiceState($this->fleetDirectory))->exclusive(function () use ($data): void {
			foreach (['seed.json', 'enrollment.json', 'identity.json'] as $name) {
				$path = $this->fleetDirectory . '/' . $name;
				if (file_exists($path) || is_link($path)) return;
			}
			if (MonitorAccess::membership($this->store->document()) !== null) return;
			PrivateFile::replace($this->fleetDirectory . '/seed.json', json_encode($data->fleetSeed, JSON_THROW_ON_ERROR) . "\n");
		});
	}
}
