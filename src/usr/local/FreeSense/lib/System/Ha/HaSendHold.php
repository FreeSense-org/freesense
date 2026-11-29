<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\Vpn\Ipsec\IpsecApply;
use Throwable;

/**
 * Which switches the sending node holds back: where saving and applying are separate steps, only what this node itself runs
 * is sent, never its unapplied changes. An area that cannot be checked is held back too.
 */
final readonly class HaSendHold {
	private const array AREAS = [
		'firewall' => SyncSections::FIREWALL,
		'routes' => ['synchronizestaticroutes'],
		'vips' => ['synchronizevirtualip'],
		'ipsec' => ['synchronizeipsec'],
	];

	/** @param array<string,Closure(DOMDocument):bool> $pending area => whether this node has unapplied changes there */
	public function __construct(private array $pending) {}

	public static function standard(ConfigurationStore $store): self {
		return new self([
			'firewall' => static function () use ($store): bool {
				$status = PolicyActivation::forStore($store)->status();
				return $status['configured_sha256'] === null || $status['configured_sha256'] !== $status['active_sha256'];
			},
			'routes' => static fn(DOMDocument $document): bool => (new StaticRouteService($store))->status('all', $document)['pending'] ?? true,
			'vips' => static function (DOMDocument $document) use ($store): bool {
				$service = new VirtualIpService($store);
				$saved = VirtualIps::approvedLinks($document, VirtualIps::draft($document)['addresses']);
				return VirtualIpService::digest($saved) !== $service->status()['active'];
			},
			'ipsec' => static fn(DOMDocument $document): bool => IpsecApply::pending($document),
		]);
	}

	/**
	 * Call without the configuration lock: the checks take it themselves.
	 * @param list<string> $flags the switches to be sent
	 * @return list<string> those that are held back
	 */
	public function held(DOMDocument $document, array $flags): array {
		$held = [];
		foreach (self::AREAS as $area => $switches) {
			$selected = array_values(array_intersect($flags, $switches));
			if ($selected === [] || !isset($this->pending[$area])) {
				continue;
			}
			try {
				$pending = ($this->pending[$area])($document);
			} catch (Throwable) {
				$pending = true;
			}
			if ($pending) {
				$held = [...$held, ...$selected];
			}
		}
		return $held;
	}
}
