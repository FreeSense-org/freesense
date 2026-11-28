<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use Throwable;

/**
 * Apply Changes of VPN > IPsec (pinned ipsec_apply_changes(): ipsec_configure() then filter_configure()): reconfigure the
 * IPsec service from the saved section, record which section revision is active (the page shows "pending changes" while
 * the saved revision differs, like the 1.2 dirty flag), then activate the saved firewall policy through its owner so the
 * IKE/ESP permits, enc0 rules and NAT follow. A firewall that cannot be activated is reported; IPsec stays applied.
 */
final class IpsecApply {
	public const string STATE = '/var/run/freesense-ipsec';

	/** @return array<string,mixed> */
	public static function run(ConfigurationStore $store, callable $authorize, bool $restart = false): array {
		if (PHP_OS !== 'FreeBSD') {
			throw new RuntimeException('Applying IPsec requires FreeBSD.');
		}
		$state = new PrivateServiceState(self::STATE);
		$report = $state->exclusive(static fn(): array => $store->withLockedDocument(static function (DOMDocument $document) use ($authorize, $state, $restart, $store): array {
			$authorize($document);
			$service = new IpsecService($state);
			if ($restart) {
				$service->stop();
			}
			try {
				$live = IpsecFailover::liveSelection($store, $document, time());
				$result = $service->apply($document, (new SnapshotCollector())->collect(), $live);
				(new IpsecFailover($store))->remember($live);
			} catch (Throwable $error) {
				throw new RuntimeException($error->getMessage() !== '' ? $error->getMessage() : 'IPsec could not be applied.', previous: $error);
			}
			PrivateFile::replace(self::STATE . '/applied.revision', TunnelCatalog::revision($document));
			return $result;
		}));
		$firewall = 'applied';
		try {
			$candidate = $store->withLockedDocument(static fn(DOMDocument $doc): SavedCandidate => SavedCandidate::fromDocument($doc));
			PolicyActivation::forStore($store)->apply(hash('sha256', $candidate->text));
		} catch (Throwable $error) {
			$firewall = 'pending: ' . $error->getMessage();
		}
		return ['state' => $report['state'], 'tunnels' => $report['tunnels'], 'notes' => $report['log'], 'firewall' => $firewall,
			'message' => $report['state'] === 'running' ? 'IPsec changes applied.' : 'IPsec is disabled: no phase 1 entry is enabled.'];
	}

	/** Whether the saved section differs from the one last applied (the 1.2 "ipsec" dirty flag). */
	public static function pending(DOMDocument $document): bool {
		$file = self::STATE . '/applied.revision';
		$applied = is_file($file) ? trim((string)@file_get_contents($file)) : '';
		$section = (new IpsecSection($document))->settings;
		return $applied !== TunnelCatalog::revision($document) && ($section !== [] || $applied !== '');
	}
}
