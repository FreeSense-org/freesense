<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationDocument;
use InvalidArgumentException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Management\ServerCertificate;
use FreeSense\Management\TransportSockets;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\Ssh\SshdSettings;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/** Authenticated, role-scoped node endpoints over WireGuard or an explicitly enabled TLS origin. */
final readonly class NodeTransport {
	public const string RUN = '/var/run/freesense-fleet-node';
	public const string NETWORK_RUN = '/var/run/freesense-fleet-network';
	public const string ORIGIN_RUN = '/var/run/freesense-fleet-origin';
	public const int ORIGIN_PORT = 18444;
	private const string SOCKET = 'callback.sock';
	private PrivateServiceState $state;
	private SupervisedDaemon $front;
	private SupervisedDaemon $backend;
	private TransportSockets $sockets;

	public function __construct(private ConfigurationStore $store, private string $run = self::RUN) {
		if (!in_array($run,[self::RUN,self::ORIGIN_RUN,self::NETWORK_RUN],true)) throw new RuntimeException('Unexpected Fleet transport instance.');
		if (!is_dir($run) && @mkdir($run,0755)) chmod($run,0755);
		if (realpath($run) !== $run || !is_dir($run) || fileowner($run) !== 0 || (fileperms($run) & 07777) !== 0755) {
			throw new RuntimeException('Invalid Fleet callback service directory.');
		}
		$this->state = new PrivateServiceState($run . '/control');
		$this->sockets = new TransportSockets($run);
		$nginx = '/usr/local/sbin/nginx';
		$arguments = ['-e','/dev/null','-c',$this->state->directory . '/nginx.conf'];
		$this->front = new SupervisedDaemon(new PrivateServiceState($run . '/control/front'), $nginx, $arguments,
			processTitle: 'nginx: master process ' . $nginx . ' ' . implode(' ', $arguments));
		$this->backend = new SupervisedDaemon(new PrivateServiceState($run . '/control/backend'), realpath(PHP_BINARY),
			['/usr/local/libexec/freesense-fleet-callback', $store->directory, $run]);
	}

	private function channel(): ?string {
		$channel = PrivateFile::read($this->state->directory . '/channel',64);
		if ($channel !== null && !preg_match('/\A[a-f0-9]{64}\z/', $channel)) throw new RuntimeException('Invalid Fleet service channel.');
		return $channel;
	}

	private function frontReady(int $pid, NodeCallback $callback, ?NodeNetworkListener $network = null): bool {
		$sockets = new SystemInfo();
		$listeners = [];
		foreach (['inet','inet6'] as $family) {
			foreach ($sockets->sockets($family) as $socket) {
				if ($socket['pid'] === $pid && $socket['listening'] && str_starts_with($socket['proto'],'tcp')) {
					$listeners[] = [$socket['proto'], $socket['local']['address'], $socket['local']['port']];
				}
			}
		}
		if ($network !== null) return $listeners === [['tcp4',$network->address,NodeCallback::PORT]];
		return $listeners === ($this->origin() ? [['tcp4','127.0.0.1',self::ORIGIN_PORT]] : [['tcp6', $callback->address, NodeCallback::PORT]]);
	}

	public function ready(NodeCallback $callback, ?NodeNetworkListener $network = null): bool {
		$front = $this->front->pid();
		$back = $this->backend->pid();
		return $front !== null && $back !== null && $this->sockets->ready(self::SOCKET, $back, 'www') && $this->frontReady($front, $callback, $network);
	}

	private function stopListener(): void {
		$this->front->stop();
		$this->backend->stop();
		$this->sockets->remove(self::SOCKET,'www');
	}

	private function stopOwned(): void {
		$this->stopListener();
		if ($this->run === self::RUN && !PrivateServiceState::absent('/var/run/freesense-' . OverlayPlan::NODE)) (new OverlayDevice(OverlayPlan::NODE))->stop();
	}

	public function stop(): void {
		$this->state->exclusive($this->stopOwned(...));
	}

	private static function authority(NodeCallback $callback): string {
		return '[' . $callback->address . ']:' . NodeCallback::PORT;
	}

	private function identity(DOMDocument $doc, NodeCallback $callback): array {
		$member = MonitorAccess::membership($doc);
		$identity = (new NodeFiles($this->store->directory))->identity();
		if ($member === null || $identity === null || ($identity['retiring'] ?? false)
			|| $member['id'] !== $identity['key_id'] || $member['public']['role'] !== ($identity['membership']['role'] ?? 'monitor') || $member['public']['node'] !== $identity['membership']['node']) {
			throw new RuntimeException('Fleet identity is unavailable or retired.');
		}
		MonitorAccess::requireCredential($doc,$member['id'],$identity['verifier']);
		$plan = OverlayPlan::node($identity);
		if ($plan->address !== $callback->address || array_column($plan->peers, 'host') !== [$callback->peer]) {
			throw new RuntimeException('The local Fleet membership and the approved overlay differ.');
		}
		return [$identity,$plan];
	}

	private function origin(): bool {
		return $this->run === self::ORIGIN_RUN;
	}

	private function originConsentPath(): string {
		return (new NodeFiles($this->store->directory))->directory . '/loopback-origin';
	}

	public static function originEnabled(ConfigurationStore $store, DOMDocument $doc, bool $managed = false): bool {
		$member = MonitorAccess::membership($doc);
		$files = new NodeFiles($store->directory);
		$consent = $files->read($files->directory . '/loopback-origin');
		if ($member === null || $consent === null) return false;
		$base = $member['id'] . ':' . $member['public']['node'];
		return (!$managed && hash_equals($base,$consent))
			|| ($member['public']['role'] === 'managed' && hash_equals($base . ':managed',$consent));
	}

	public function enableOrigin(DOMDocument $doc, bool $managed = false): void {
		if (!$this->origin()) throw new RuntimeException('Choose the Fleet loopback origin.');
		$member = MonitorAccess::membership($doc);
		$callback = NodeCallback::fromDocument($doc);
		if ($member === null || $callback === null) throw new RuntimeException('Enroll this Fleet node before enabling the origin.');
		$this->identity($doc,$callback);
		if ($managed && $member['public']['role'] !== 'managed') throw new RuntimeException('Managed DNS requires an explicitly managed enrollment.');
		PrivateFile::replace($this->originConsentPath(),$member['id'] . ':' . $member['public']['node'] . ($managed ? ':managed' : ''));
		$this->apply($doc);
	}

	public function disableOrigin(): void {
		if (!$this->origin()) throw new RuntimeException('Choose the Fleet loopback origin.');
		(new NodeFiles($this->store->directory))->remove($this->originConsentPath());
		$this->stop();
	}

	/** Reserve only an authenticated member's empty clone before PF compiles a rule referencing its interface. */
	public function prepare(DOMDocument $doc): void {
		$callback = NodeCallback::fromDocument($doc);
		if ($callback === null || $this->run !== self::RUN) return;
		$this->identity($doc,$callback);
		(new OverlayDevice(OverlayPlan::NODE))->prepare();
	}

	public function apply(DOMDocument $doc, ?SavedCandidate $active = null): void {
		$this->state->exclusive(function () use ($doc,$active): void {
			try {
				$callback = NodeCallback::fromDocument($doc) ?? throw new RuntimeException('There is no enrolled Fleet callback.');
				$network = null;
				if ($this->run === self::NETWORK_RUN) {
					$network = NodeNetworkListener::fromDocument($doc) ?? throw new RuntimeException('The Fleet network listener is disabled.');
					$network->requirePermit($active ?? throw new RuntimeException('Confirm the System firewall first.'));
					$network->verifyAddresses((new SystemInfo())->interfaces());
				} elseif ($this->origin()) {
					if (!self::originEnabled($this->store,$doc)) throw new RuntimeException('The local Fleet origin is disabled.');
				} else {
					$callback->requirePermit($active ?? throw new RuntimeException('Confirm the System firewall first.'));
				}
				[$identity,$plan] = $this->identity($doc,$callback);
				[$lan] = InterfaceBinding::forRole($doc,'lan')->configuredStaticIpv4();
				$tls = ServerCertificate::forAddress((new NodeFiles($this->store->directory))->directory . '/node-tls', $lan);
				if (!hash_equals($identity['local_fingerprint'],$tls->fingerprint)) throw new RuntimeException('The enrolled Fleet certificate changed.');
				if ($this->run === self::RUN) (new OverlayDevice(OverlayPlan::NODE))->apply($plan);
				$channel = $this->channel() ?? bin2hex(random_bytes(32));
				$managed = ($identity['membership']['role'] ?? 'monitor') === 'managed'
					&& ($network === null || $network->managed) && (!$this->origin() || self::originEnabled($this->store,$doc,true));
				$config = match ($this->run) {
					self::NETWORK_RUN => ProtocolServer::nginx($network->address,$network->address . ':' . NodeCallback::PORT,$network->peer,$tls,$this->run,$channel,true,$callback->address,$managed,$network),
					self::ORIGIN_RUN => ProtocolServer::nginx('127.0.0.1', '127.0.0.1:' . self::ORIGIN_PORT, '127.0.0.1', $tls, $this->run, $channel, true, $callback->address, $managed),
					default => ProtocolServer::nginx($callback->address, self::authority($callback), $callback->peer, $tls, $this->run, $channel, true, managed:$managed),
				};
				$path = $this->state->directory . '/nginx.conf';
				if ($this->ready($callback,$network) && is_file($path) && file_get_contents($path) === $config) return;
				$this->stopListener();
				PrivateFile::replace($this->state->directory . '/channel',$channel);
				PrivateFile::replace($path,$config);
				$this->backend->start(fn(int $pid): bool => $this->sockets->ready(self::SOCKET,$pid,'www'));
				$this->front->start(fn(int $pid): bool => $this->frontReady($pid,$callback,$network));
			} catch (\Throwable $error) {
				$this->stopOwned();
				throw $error;
			}
		});
	}

	public function serve(): void {
		$channel = $this->channel() ?? throw new RuntimeException('The Fleet callback is disabled.');
		$path = $this->run . '/' . self::SOCKET;
		if (file_exists($path) || is_link($path)) throw new RuntimeException('The Fleet callback socket is in use.');
		$mask = umask(0077);
		try { $server = stream_socket_server('unix://' . $path); } finally { umask($mask); }
		if (!$server || !chgrp($path,'www') || !chmod($path,0660)) throw new RuntimeException('Cannot protect Fleet callback socket.');
		$firewall = $this->origin() ? null : PolicyActivation::forStore($this->store);
		$bound = $this->run === self::NETWORK_RUN ? NodeNetworkListener::fromDocument($this->store->document()) : null;
		while (true) {
			$stream = @stream_socket_accept($server,-1);
			if (!$stream) continue;
			try {
				ProtocolServer::serve($stream,$channel,fn($method,$route,$auth,$body,$peer,$host) =>
					$this->dispatch($method,$route,$auth,$body,$peer,$host,$firewall,$bound),true,true);
			} finally { fclose($stream); }
		}
	}

	private function dispatch(string $method, string $route, #[\SensitiveParameter] string $auth, array $body, string $peer, string $host,
		?PolicyActivation $firewall, ?NodeNetworkListener $bound): array {
		$users = in_array($route,[NodeCallback::USERS_PREVIEW,NodeCallback::USERS_APPLY],true);
		$authorize = function (DOMDocument $doc) use ($route,$method,$auth,$peer,$host,$firewall,$bound,$users): array {
			$callback = NodeCallback::fromDocument($doc);
			if ($callback === null || $peer !== ($bound?->peer ?? ($this->origin() ? '127.0.0.1' : $callback->peer)) || $host !== self::authority($callback)) throw new \FreeSense\Auth\Accounts\AccountRefused(new \FreeSense\Auth\Accounts\Refusal(403,'Fleet access denied.'));
			$managed = $route !== NodeCallback::PATH;
			if (!NodeCallback::authorizes($doc,$auth,$managed)) throw new \FreeSense\Auth\Accounts\AccountRefused(new \FreeSense\Auth\Accounts\Refusal(403,'Fleet access denied.'));
			[$node] = $this->identity($doc,$callback);
			if ($this->run === self::NETWORK_RUN) {
				if ($bound === null || $bound != NodeNetworkListener::fromDocument($doc) || ($managed && !$bound->managed)) throw new \FreeSense\Auth\Accounts\AccountRefused(new \FreeSense\Auth\Accounts\Refusal(403,'Fleet access denied.'));
				$bound->requirePermit($firewall->activeForLockedDocument($doc));
				$bound->verifyAddresses((new SystemInfo())->interfaces());
			} elseif ($this->origin()) {
				if (!self::originEnabled($this->store,$doc,$managed)) throw new \FreeSense\Auth\Accounts\AccountRefused(new \FreeSense\Auth\Accounts\Refusal(403,'Fleet access denied.'));
			} else {
				$callback->requirePermit($firewall->activeForLockedDocument($doc));
			}
			if ($method!=='GET' && $route!==NodeCallback::USERS_PREVIEW && NodeChangePause::status(new NodeFiles($this->store->directory),$doc)['active']) {
				throw new \FreeSense\Auth\Accounts\AccountRefused(new \FreeSense\Auth\Accounts\Refusal(403,'Fleet changes are suspended locally.'));
			}
			if ($users && !NodeUsers::enabled(new NodeFiles($this->store->directory),$doc)) throw new \FreeSense\Auth\Accounts\AccountRefused(new \FreeSense\Auth\Accounts\Refusal(403,'Fleet account access denied.'));
			return $node;
		};
		$handle = function (DOMDocument $doc, ?string $before = null, ?\Closure $commit = null) use ($route,$body,$method,$authorize): array {
			$node = $authorize($doc);
			$role = $node['membership']['role'] ?? 'monitor';
			$nodeId = $node['membership']['node'];
			if ($route === NodeCallback::USERS_PREVIEW) {
				$values = NodeUsers::preview($doc,$nodeId,$body);
			} elseif ($route === NodeCallback::BACKUP_PATH) {
				if (!NodeBackup::enabled(new NodeFiles($this->store->directory),$doc)) return [403,['error'=>['code'=>'forbidden']]];
				$values = NodeBackup::export($this->store,$doc,$nodeId);
			} elseif ($route === NodeCallback::VAULT_PATH) {
				if (!NodeReplicaVault::enabled(new NodeFiles($this->store->directory),$doc)) return [403,['error'=>['code'=>'forbidden']]];
				$vault = new NodeReplicaVault(new NodeFiles($this->store->directory));
				$values = $method === 'GET' ? $vault->list() : $vault->handle($body);
			} elseif ($route === NodeCallback::TIME_PATH) {
				$values = $method === 'GET' ? NodeTimeTemplate::snapshot($doc,$nodeId)
					: NodeTimeTemplate::commit($doc,$before,$commit,$nodeId,$body);
			} elseif ($route === NodeCallback::SNMP_PATH) {
				$values = $method === 'GET' ? NodeSnmpTemplate::snapshot($doc,$nodeId)
					: NodeSnmpTemplate::commit($doc,$before,$commit,$nodeId,$body);
			} elseif ($route === NodeCallback::SYSLOG_PATH) {
				$values = $method === 'GET' ? NodeSyslogTemplate::snapshot($doc,$nodeId)
					: NodeSyslogTemplate::commit($doc,$before,$commit,$nodeId,$body,function(DOMDocument $current): bool {
						\FreeSense\System\RemoteSyslogService::forStore($this->store)->apply($current,\FreeSense\System\RemoteSyslog::draft($current)['revision']);
						return true;
					});
			} elseif ($route === NodeCallback::DNS_PATH) {
				$values = $method === 'GET' ? NodeDnsTemplate::snapshot($doc,$nodeId)
					: NodeDnsTemplate::commit($doc,$before,$commit,$nodeId,$body);
			} else {
				$sshd = AdminAccessConfig::sshd(AdminAccessConfig::stored($doc));
				$values = ['node'=>$nodeId,'role'=>$role,'hostname'=>(string)(new DOMXPath($doc))->evaluate('string(/freesense/system/hostname)'),
					'sshKeyOnly'=>!$sshd->enabled || $sshd->authentication === SshdSettings::KEY_ONLY,
					'version'=>is_file('/etc/version') ? trim((string)file_get_contents('/etc/version',length:128)) : '',
					'revision'=>hash('sha256',$doc->saveXML())];
				try { $values['health'] = NodeHealth::read($nodeId); }
				catch (\RuntimeException|\JsonException) { $values['health'] = null; }
				if ($role==='managed') {
					$pause=NodeChangePause::status(new NodeFiles($this->store->directory),$doc);
					$values['changePause']=['active'=>$pause['active'],'until'=>$pause['until']];
				}
				try { $values['updates'] = NodeUpdateInventory::read($nodeId); }
				catch (\RuntimeException|\JsonException) { $values['updates'] = null; }
			}
			return [200,['data'=>['values'=>$values]]];
		};
		try {
			if ($method === 'POST' && $route === NodeCallback::USERS_APPLY) {
				$values = NodeUsers::apply($this->store,static fn(DOMDocument $doc): string => $authorize($doc)['membership']['node'],$body);
				return [200,['data'=>['values'=>$values]]];
			}
			if ($method === 'POST' && in_array($route,[NodeCallback::DNS_PATH,NodeCallback::TIME_PATH,NodeCallback::SNMP_PATH,NodeCallback::SYSLOG_PATH],true)) {
				return $this->store->exchange(static fn($before,$history,$commit) => $handle(ConfigurationDocument::parse($before),$before,$commit));
			}
			return $this->store->withLockedDocument($handle);
		} catch (\FreeSense\Auth\Accounts\AccountRefused $denied) {
			return [$denied->status(),['error'=>['code'=>'refused']]];
		} catch (\LengthException) {
			return [413,['error'=>['code'=>'too_large']]];
		} catch (InvalidArgumentException) {
			return [422,['error'=>['code'=>'invalid_request']]];
		} catch (DomainException) {
			return [409,['error'=>['code'=>'conflict']]];
		} catch (\Throwable) {
			return [503,['error'=>['code'=>'unavailable']]];
		}
	}
}
