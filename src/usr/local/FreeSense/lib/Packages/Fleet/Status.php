<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\Fleet;

use DOMDocument;
use FreeSense\Fleet\NodeDnsTemplate;
use FreeSense\Fleet\MonitorAccess;
use FreeSense\Fleet\NodeEnrollment;
use FreeSense\Fleet\NodeFiles;
use FreeSense\Fleet\NodeJoin;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Fleet\FactorySeed;
use FreeSense\Http\FileAttachment;
use FreeSense\Http\Packages\ConfirmedPackagePage;
use FreeSense\Http\Packages\PackageArchiveReader;
use FreeSense\Http\Packages\PackageRefused;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Fleet\NodeCallback;
use FreeSense\Fleet\NodeNetworkListener;
use FreeSense\Fleet\NodeTransport;
use FreeSense\System\Native\SystemInfo;
use FreeSense\Validation\InvalidField;

final readonly class Status implements ConfirmedPackagePage, PackageArchiveReader {
	private ConfigurationStore $store;

	/** $controller replaces the pinned TLS client in tests. */
	public function __construct(?ConfigurationStore $store = null, private ?\Closure $controller = null) {
		$this->store = $store ?? new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public function values(): array {
		try {
			$files = new NodeFiles($this->store->directory);
			$doc = $this->store->document();
			$member = MonitorAccess::membership($doc);
			if ($member !== null) {
				$identity = $files->identity();
				if ($identity === null || ($identity['retiring'] ?? false) || ($identity['membership']['role'] ?? 'monitor') !== $member['public']['role'] || $identity['membership']['node'] !== $member['public']['node'] || $identity['key_id'] !== $member['id']) {
					throw new \RuntimeException('Fleet identity differs.');
				}
				MonitorAccess::requireCredential($doc,$member['id'],$identity['verifier']);
				$callback = NodeCallback::fromDocument($doc);
				$serving = $callback !== null && is_dir(NodeTransport::RUN) && (new NodeTransport($this->store))->ready($callback);
				$origin = 'Disabled';
				if ($callback !== null && NodeTransport::originEnabled($this->store,$doc)) {
					$origin = is_dir(NodeTransport::ORIGIN_RUN) && (new NodeTransport($this->store,NodeTransport::ORIGIN_RUN))->ready($callback)
						? 'Listening' : 'Pending';
				}
				$claim = [];
				if ($member['public']['role'] === 'managed') {
					$claim['changePause'] = \FreeSense\Fleet\NodeChangePause::status($files,$doc);
					$claim['userConsentRevision'] = \FreeSense\Fleet\NodeUsers::consentRevision($files,$doc);
					$claim['userAccess'] = \FreeSense\Fleet\NodeUsers::enabled($files,$doc);
					$claim['backupExport'] = \FreeSense\Fleet\NodeBackup::enabled($files,$doc);
					$claim['replicaCopies'] = \FreeSense\Fleet\NodeReplicaVault::enabled($files,$doc);
					$dns = NodeDnsTemplate::snapshot($doc,$member['public']['node']);
					if ($dns['owner'] !== null) $claim += ['dnsOwner'=>$dns['owner'],'dnsRevision'=>$dns['revision'],'dnsConflict'=>$dns['conflict']];
				}
				$network = NodeNetworkListener::fromDocument($doc);
				$networkFields = ['networkRevision'=>NodeNetworkListener::revision($doc)];
				if ($network !== null) $networkFields['network'] = ['method'=>$network->method,'address'=>$network->address,'peer'=>$network->peer,
					'managed'=>$network->managed,'listening'=>$callback !== null && is_dir(NodeTransport::NETWORK_RUN) && (new NodeTransport($this->store,NodeTransport::NETWORK_RUN))->ready($callback,$network)];
				return [...$networkFields,...$claim,'state'=>'enrolled','origin'=>$origin,'originManaged'=>NodeTransport::originEnabled($this->store,$doc,true),'management'=>$serving ? 'Listening' : 'Transport pending','fingerprint'=>$identity['controller_fingerprint'],...$member['public']];
			}
			$pending = $files->journal();
			if ($pending !== null) return ['state'=>$pending['stage'],'code'=>$pending['code']] + (isset($pending['role']) && $pending['role'] === 'managed' ? ['role'=>'managed'] : []);
			$raw = $files->read($files->seed);
			if ($raw === null) return ['state'=>'not enrolled'];
			$seed = FactorySeed::parse($raw,time());
			return ['state'=>'seed ready','mode'=>$seed->mode,'transport'=>$seed->transport,'controller'=>'https://' . $seed->authority] + ($seed->role !== null ? ['role'=>$seed->role] : []);
		} catch (\Throwable) {
			return ['state'=>'needs attention'];
		}
	}

	/** The opaque controller copies held here, as one recovery archive for a replacement controller. Only while the local consent stands. */
	public function archive(): FileAttachment {
		$files = new NodeFiles($this->store->directory);
		if (!\FreeSense\Fleet\NodeReplicaVault::enabled($files,$this->store->document())) throw new \RuntimeException('Controller copies are not allowed on this firewall.');
		$path = $this->store->directory . '/replicas-export.tmp';
		(new \FreeSense\Fleet\NodeReplicaVault($files))->export($path);
		$stream = fopen($path,'rb');
		$size = filesize($path);
		unlink($path);
		if ($stream === false || $size === false) throw new \RuntimeException('Could not prepare the recovery archive.');
		return new FileAttachment('fleet-controller-copies.json',$size,$stream,true);
	}

	public static function consoleSummary(string $directory): ?string {
		$status = (new self(new ConfigurationStore($directory)))->values();
		return match ($status['state']) {
			'enrolled' => 'Fleet ' . $status['role'] . ' enrolled. ' . $status['management'] . '.',
			'completing' => 'Fleet enrollment completing.',
			'awaiting approval' => 'Fleet awaiting controller approval.',
			'needs attention' => 'Fleet enrollment needs attention.',
			default => null
		};
	}

	/** The web join flow. Network steps run inside the configuration transaction, so the pinned client keeps its 8 second limit per request. */
	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		try {
			if ($operation === 'check') return NodeJoin::check($fields['invitation'], $fields['join_key'] ?? '');
			$node = new NodeEnrollment($this->store, $this->controller, new SystemInfo(), static fn(callable $change) => $change($doc));
			switch ($operation) {
				case 'networkConfigure':
				case 'networkDisable':
					if (!hash_equals(NodeNetworkListener::revision($doc),$fields['revision'])) throw new \InvalidArgumentException('Refresh the Fleet listener settings before changing them.');
					if ($operation === 'networkDisable') NodeNetworkListener::remove($doc);
					else NodeNetworkListener::configure($doc,$fields['method'],$fields['address'],$fields['peer'],$fields['managed'] ?? false);
					if (is_dir(NodeTransport::NETWORK_RUN)) (new NodeTransport($this->store,NodeTransport::NETWORK_RUN))->stop();
					break;
				case 'dnsRelease':
					$member = MonitorAccess::membership($doc);
					if ($member === null || $member['public']['role'] !== 'managed' || !isset($fields['revision'])
						|| NodeDnsTemplate::snapshot($doc,$member['public']['node'])['revision'] !== $fields['revision']) throw new \InvalidArgumentException('Review the current DNS ownership before releasing it.');
					NodeDnsTemplate::release($doc);
					break;
				case 'replicasEnable':
				case 'replicasDisable':
					$files = new NodeFiles($this->store->directory);
					if ($operation === 'replicasEnable') \FreeSense\Fleet\NodeReplicaVault::enable($files,$doc);
					else \FreeSense\Fleet\NodeReplicaVault::disable($files);
					break;
				case 'originEnableManaged':
					(new NodeTransport($this->store,NodeTransport::ORIGIN_RUN))->enableOrigin($doc,true);
					break;
				case 'originEnable':
					(new NodeTransport($this->store,NodeTransport::ORIGIN_RUN))->enableOrigin($doc);
					break;
				case 'originDisable':
					(new NodeTransport($this->store,NodeTransport::ORIGIN_RUN))->disableOrigin();
					break;
				case 'join':
					// A form shows a reason only beside a field; the join says why it was refused.
					try { $this->join($node, $fields); }
					catch (\InvalidArgumentException $error) { throw $error; }
					catch (\RuntimeException $error) { throw new InvalidField('invitation', $error->getMessage()); }
					break;
				case 'resume':
					if ($node->resume()) return $this->values() + ['settle' => true];
					break;
				case 'cancel': $node->cancel(); break;
				case 'discard': $node->discard(); break;
				case 'leave': $node->leave(); break;
				default: throw new \InvalidArgumentException('Unknown Fleet operation.');
			}
			return $this->values();
		} catch (\InvalidArgumentException $error) {
			throw $error;
		} catch (\RuntimeException $error) {
			throw new PackageRefused($error->getMessage());
		} catch (\Throwable) {
			throw new PackageRefused('Fleet enrollment failed. Verify the invitation, PHP sodium support and the controller.');
		}
	}

	public function executeConfirmed(string $operation, array $fields, DOMDocument $doc, SavedCandidate $active): array {
		if ($operation !== 'transport') throw new \InvalidArgumentException('Unknown Fleet transport operation.');
		try { (new NodeTransport($this->store))->apply($doc,$active); }
		catch (\RuntimeException $error) { throw new PackageRefused($error->getMessage()); }
		return $this->values();
	}

	private function join(NodeEnrollment $node, array $fields): void {
		$invitation = $fields['invitation'] ?? '';
		$key = trim($fields['join_key'] ?? '');
		if ($invitation === '') {
			if ($this->values()['state'] !== 'seed ready') throw new InvalidField('invitation', 'Paste the invitation from the controller.');
			$node->request($key !== '' ? $key : null, ($fields['managed'] ?? false) ? 'managed' : 'monitor');
			return;
		}
		[$json, $typed] = NodeJoin::seed($invitation, $key);
		$node->request($typed, ($fields['managed'] ?? false) ? 'managed' : 'monitor', $json);
	}
}
