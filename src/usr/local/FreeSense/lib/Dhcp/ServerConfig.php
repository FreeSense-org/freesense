<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Configuration of the one Kea DHCPv4 instance: one subnet with one dynamic pool per enabled internal interface. */
final readonly class ServerConfig {
	// Kea config-get expands every reservation with its native defaults and identifier spelling.
	public const int READBACK_LIMIT = 8388608;
	public const int MAX_SCOPES = 64;

	/** @param list<Scope> $scopes ordered by subnet ID @param list<string> $waiting enabled interfaces that are not up */
	private function __construct(public array $scopes, private ?string $domain, public array $waiting = [], private ?GlobalSettings $global = null) {}

	/** The scopes that can be served now. An interface that is not up waits; with none up at all the server cannot start. */
	public static function fromDocument(DOMDocument $document, InterfaceSnapshot $snapshot): ?self {
		$config = self::fromSaved($document);
		if ($config === null) {
			return null;
		}
		$live = [];
		foreach ($snapshot->devices as $device) {
			foreach ($device['inet'] as $inet) {
				$live[] = $inet['address'];
			}
		}
		$ready = $waiting = [];
		$failure = null;
		foreach ($config->scopes as $scope) {
			try {
				InterfaceBinding::requireStaticIpv4($snapshot->devices, $scope->device, $scope->address, $scope->prefix);
			} catch (InvalidArgumentException $error) {
				$failure ??= $error;
				$waiting[] = ServerInterfaces::label($document, $scope->role);
				continue;
			}
			foreach ($live as $address) {
				foreach ($scope->pools as [$pool]) {
					$pool->exclude($address);
				}
			}
			StaticMappings::checkAddresses($scope->reservations, $scope->network, $live, null);
			$ready[] = $scope;
		}
		if ($ready === []) {
			throw $failure;
		}
		return new self($ready, $config->domain, $waiting, $config->global);
	}

	/** Validate a draft against the saved assignments before persisting a management transaction. */
	public static function fromSaved(DOMDocument $document): ?self {
		$settings = ScopeSettings::all($document);
		foreach ($settings as $role => $scope) {
			foreach (\FreeSense\Network\VirtualIp\VirtualIps::choices($document, $role, 4) as $vip) {
				$scope->requireFreeAddress($vip['address']);
			}
		}
		$enabled = count(array_filter($settings, static fn(ScopeSettings $row): bool => $row->enabled));
		$scopes = [];
		// As 1.2, a saved server on an interface that can no longer be served is skipped, not an error.
		foreach (ServerInterfaces::offered($document) as $role => $facts) {
			if (!($settings[$role] ?? null)?->enabled) {
				continue;
			}
			try {
				$scopes[] = Scope::compile($document, $settings[$role], $facts);
			} catch (InvalidField $error) {
				throw $enabled > 1 ? new InvalidField($error->field, $facts['label'] . ': ' . $error->getMessage()) : $error;
			}
		}
		if (count($scopes) > self::MAX_SCOPES) {
			throw new InvalidArgumentException('The DHCP server serves at most ' . self::MAX_SCOPES . ' interfaces.');
		}
		foreach ($scopes as $index => $scope) {
			foreach (array_slice($scopes, $index + 1) as $other) {
				if (IpLiteral::parse($scope->network)->overlaps(IpLiteral::parse($other->network))) {
					throw new InvalidField('from', 'The subnets of two interfaces with a DHCP server overlap.');
				}
			}
		}
		return $scopes === [] ? null : new self($scopes, self::domainName($document), [], GlobalSettings::fromDocument($document));
	}

	/** @return list<array{interface:string,device:string,address:string,id:int}> what the running server must be bound to */
	public function listeners(): array {
		return array_map(static fn(Scope $scope): array => ['interface' => $scope->role, 'device' => $scope->device,
			'address' => $scope->address, 'id' => $scope->id], $this->scopes);
	}

	public function render(string $leaseFile): string {
		if (!preg_match('~\A/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)+[A-Za-z0-9_-][A-Za-z0-9._-]*\.csv\z~', $leaseFile)
			|| strlen(dirname($leaseFile) . '/control.sock') > 103 || strlen(basename($leaseFile)) > 240) {
			throw new InvalidArgumentException('Choose an absolute lease CSV path in the managed Kea directory.');
		}
		$devices = array_map(static fn(Scope $scope): string => $scope->device, $this->scopes);
		// Kea reports its interface set sorted.
		sort($devices, SORT_STRING);
		$config = [
			'interfaces-config' => ['interfaces' => $devices, 'dhcp-socket-type' => 'raw'],
			'hooks-libraries' => [['library' => 'libdhcp_lease_cmds.so'],
				['library' => 'libdhcp_run_script.so', 'parameters' => ['name' => Dhcp6Server::HOOK_SCRIPT, 'sync' => false]]],
			'lease-database' => ['type' => 'memfile', 'persist' => true, 'name' => $leaseFile],
			'control-sockets' => [['socket-type' => 'unix', 'socket-name' => dirname($leaseFile) . '/control.sock']],
			'subnet4' => [],
		];
		$classes = $known = [];
		foreach ($this->scopes as $scope) {
			[$subnet, $named] = $scope->kea($this->domain);
			$config['subnet4'][] = $subnet;
			array_push($classes, ...$named);
			foreach ($scope->reservations as $row) {
				$entry = $row->mac !== null ? ['hw-address' => $row->mac] : ['client-id' => $row->clientId];
				$known[implode('', $entry)] = $entry;
			}
		}
		if ($classes !== []) {
			$config['client-classes'] = $classes;
		}
		if (str_contains(json_encode($config, JSON_THROW_ON_ERROR), '"ldap-server"')) {
			$config['option-def'] = [['space' => 'dhcp4', 'name' => 'ldap-server', 'code' => 95, 'type' => 'string']];
		}
		if ($known !== []) {
			$config['host-reservation-identifiers'] = ['hw-address', 'client-id'];
		}
		// "Allow known clients from any interface": one global entry per identifier of a static mapping anywhere.
		if (array_any($this->scopes, static fn(Scope $scope): bool => $scope->knowsEveryInterface())) {
			$config['reservations'] = array_values($known);
		}
		if ($this->global !== null) {
			$config = $this->global->apply($config);
		}
		return json_encode(['Dhcp4' => $config], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
	}

	/** @return array<string,string> the TLS files of the high availability link: file name => contents */
	public function files(): array {
		return $this->global?->haFiles ?? [];
	}

	/** Clients get the system domain unless their interface or pool names another. */
	private static function domainName(DOMDocument $doc): ?string {
		$value = trim((string)(new DOMXPath($doc))->evaluate('string(/freesense/system/domain)'));
		return $value !== '' && TextFormat::DnsDomain->accepts($value) ? $value : null;
	}
}
