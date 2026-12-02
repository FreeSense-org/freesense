<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use DOMXPath;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Fleet\NodeNetworkListener;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\RestApi\RestApiListeners;
use FreeSense\System\RestApi\RestApiNetworks;
use FreeSense\System\RestApi\RestApiSettings;
use InvalidArgumentException;

/**
 * The 1.2 "Firewall rule" of a REST API listener (restapi_listener_filter_rules): while the API is enabled, every enabled listener
 * with that switch passes its port on its interface from its allowed networks (else the general ones), before the interface rules.
 * Localhost needs no rule. Each line is one native rule.
 */
final readonly class ApiListenerPermits {
	private const string NAME = '/\A[a-z][a-z0-9_.]{0,14}\z/';

	/** @param list<array{id:string,device:string,port:int,to:array<string,string>,sources:list<string>}> $input */
	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$settings = RestApiSettings::read($doc);
		if (!$settings->enabled) {
			return null;
		}
		$ipv6 = Ipv6Blocking::fromDocument($doc) === null;
		$targets = [];
		foreach (RestApiListeners::served($doc) as $listener) {
			if (!$listener->enable || !$listener->firewall || $listener->port < 1 || $listener->port > 65535) {
				continue;
			}
			$where = self::destination($doc, $listener->address);
			if ($where === null) {
				continue;
			}
			[$device, $to] = $where;
			if (!$ipv6) {
				unset($to['inet6']);
			}
			if ($to !== []) {
				$targets[] = ['id' => $listener->id, 'device' => $device, 'port' => $listener->port, 'to' => $to,
					'sources' => $listener->networks() ?: $settings->networks];
			}
		}
		$callback = $ipv6 ? \FreeSense\Fleet\NodeCallback::fromDocument($doc) : null;
		if ($callback !== null) $targets[] = $callback->permit();
		$network = NodeNetworkListener::fromDocument($doc);
		if ($network !== null) $targets[] = $network->permit();
		return $targets === [] ? null : self::fromInput($targets);
	}

	/** @return array{string,array<string,string>}|null device and the destination per address family */
	private static function destination(DOMDocument $doc, string $key): ?array {
		if ($key === 'lo0') {
			return null;
		}
		if ($key === 'tailscale') {
			return ['tailscale0', ['inet' => '(tailscale0)']];
		}
		if ($key === 'fleet' || str_starts_with($key, '_vip')) {
			$where = RestApiListeners::resolve($doc, $key, []);
			return $where['to'] === [] ? null : [$where['device'], $where['to']];
		}
		try {
			$binding = InterfaceBinding::selectableBindings($doc)[$key] ?? null;
		} catch (InvalidArgumentException) {
			return null;
		}
		if ($binding === null) {
			return null;
		}
		$xpath = new DOMXPath($doc);
		$to = [];
		foreach (['inet' => 'ipaddr', 'inet6' => 'ipaddrv6'] as $family => $element) {
			if (trim((string)$xpath->evaluate('string(/freesense/interfaces/' . $key . '/' . $element . ')')) !== '') {
				$to[$family] = '(' . $binding->device . ')';
			}
		}
		return [$binding->device, $to];
	}

	public static function fromInput(mixed $input): self {
		$invalid = static fn(): InvalidArgumentException => new InvalidArgumentException('Invalid REST API listener permits.');
		if (!is_array($input) || $input === [] || !array_is_list($input) || count($input) > RestApiListeners::MAX + 3) {
			throw $invalid();
		}
		$special = [];
		foreach ($input as $target) {
			$id = is_array($target) ? ($target['id'] ?? null) : null;
			if (in_array($id,[NodeCallback::ID,'fleet-direct','fleet-tailscale'],true)) {
				$key = $id === NodeCallback::ID ? 'overlay' : 'network';
				if (isset($special[$key])) throw $invalid();
				$special[$key] = true;
				if ($key === 'overlay') NodeCallback::requireExactPermit($target);
				else NodeNetworkListener::requireExactPermit($target);
			}
			if (!is_array($target) || array_keys($target) !== ['id', 'device', 'port', 'to', 'sources'] || !is_string($target['id'])
				|| (!in_array($id,[NodeCallback::ID,'fleet-direct','fleet-tailscale'],true) && preg_match('/\A[0-9a-f]{8}\z/', $target['id']) !== 1) || !is_string($target['device']) || preg_match(self::NAME, $target['device']) !== 1
				|| !is_int($target['port']) || $target['port'] < 1 || $target['port'] > 65535 || !is_array($target['to']) || $target['to'] === []
				|| array_diff(array_keys($target['to']), ['inet', 'inet6']) !== [] || !is_array($target['sources']) || !array_is_list($target['sources'])
				|| count($target['sources']) > RestApiNetworks::MAX_ENTRIES) {
				throw $invalid();
			}
			foreach ($target['to'] as $to) {
				if (!is_string($to) || ($to !== '(' . $target['device'] . ')' && filter_var($to, FILTER_VALIDATE_IP) === false)) {
					throw $invalid();
				}
			}
			if (array_any($target['sources'], static fn(mixed $source): bool => !is_string($source) || !RestApiNetworks::valid($source))) {
				throw $invalid();
			}
		}
		if (count($input) > RestApiListeners::MAX + 1 + count($special)) throw $invalid();
		return new self($input);
	}

	public function render(DefaultRuleLogging $logging): string {
		$log = $logging->passModifier();
		$lines = '';
		foreach ($this->input as $target) {
			foreach ($target['to'] as $family => $to) {
				$sources = $target['sources'] === [] ? ['any'] : array_values(array_filter($target['sources'],
					static fn(string $source): bool => str_contains($source, ':') === ($family === 'inet6')));
				foreach ($sources as $source) {
					$lines .= "pass in$log quick on {$target['device']} $family proto tcp from $source to $to port {$target['port']} keep state (if-bound) label \"fs:restapi-{$target['id']}\"\n";
				}
			}
		}
		return $lines;
	}

	/** The policy text with the permits right after the loopback pass; the automatic block rules are inserted before them. */
	public function insertInto(string $filter, DefaultRuleLogging $logging): string {
		$marker = PolicyPreview::LOOPBACK . "\n";
		$at = strpos($filter, $marker);
		if ($at === false) {
			throw new InvalidArgumentException('The policy lacks the loopback pass that the listener rules follow.');
		}
		$at += strlen($marker);
		return substr($filter, 0, $at) . $this->render($logging) . substr($filter, $at);
	}
}
