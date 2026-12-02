<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Management\ServerCertificate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Native\{SystemFacts,SystemInfo};
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\TextFormat;
use RuntimeException;

final readonly class NodeEnrollment {
	private NodeFiles $files;

	public function __construct(private ConfigurationStore $store, private ?Closure $controller = null,
		private SystemFacts $system = new SystemInfo(), private ?Closure $editor = null) {
		$this->files = new NodeFiles($store->directory);
	}

	/** Edit the configuration. The web page runs inside the configuration transaction and passes its own document through $editor; then the
	 *  step that follows the commit (finish, identity removal) is left for the next call, see settle(). */
	private function edit(callable $change): void {
		if ($this->editor !== null) ($this->editor)($change);
		else $this->store->editDocument($change);
	}

	private function requestTo(FactorySeed $seed, string $method, string $path, #[\SensitiveParameter] string $bearer, #[\SensitiveParameter] ?array $body = null): array {
		return $this->controller === null ? (new PinnedController($seed, $this->store->directory))->request($method, $path, $bearer, $body)
			: ($this->controller)($seed, $method, $path, $bearer, $body);
	}

	/** Web commands already hold the configuration lock. A CLI writer holding the Fleet lock can be waiting for it. */
	private function exclusive(Closure $operation): mixed {
		return (new PrivateServiceState($this->files->directory))->exclusive($operation, $this->editor === null);
	}

	public function request(#[\SensitiveParameter] ?string $typed = null, string $role = 'monitor', #[\SensitiveParameter] ?string $pastedSeed = null): void {
		$this->exclusive(function () use ($typed, $role, $pastedSeed): void {
			if ($this->files->journal() !== null) throw new RuntimeException('A Fleet enrollment is already pending. Resume or cancel it.');
			if ($pastedSeed === null) {
				$this->requestLocked($typed, $role);
				return;
			}
			$previous = $this->files->read($this->files->seed);
			$this->files->stage($pastedSeed);
			try {
				$this->requestLocked($typed, $role);
			} catch (\Throwable $error) {
				if ($this->files->journal() === null) {
					if ($previous === null) $this->files->remove($this->files->seed);
					else $this->files->stage($previous);
				}
				throw $error;
			}
		});
	}

	private function requestLocked(#[\SensitiveParameter] ?string $typed, string $role): void {
		$doc = $this->store->document();
		$old = $this->files->identity();
		if ($old !== null && ($old['retiring'] ?? false) && MonitorAccess::membership($doc) === null) $this->files->remove($this->files->directory . '/identity.json');
		elseif ($old !== null) throw new RuntimeException('A local Fleet identity already exists.');
		$bytes = $this->files->read($this->files->seed) ?? throw new RuntimeException('No Factory seed is staged.');
		$seed = FactorySeed::parse($bytes, time());
		if (!in_array($role,['monitor','managed'],true) || ($seed->role !== null && $seed->role !== $role)) {
			throw new RuntimeException('The approved local role differs from the Factory invitation.');
		}
		if ($seed->transport === 'tailscale') throw new RuntimeException('Tailscale enrollment is unavailable.');
		$id = bin2hex(random_bytes(6));
		MonitorAccess::preflight($doc, $id);
		[$lan] = InterfaceBinding::forRole($doc, 'lan')->configuredStaticIpv4();
		$cert = ServerCertificate::forAddress($this->files->directory . '/node-tls', $lan, true);
		$inventory = self::inventory($doc, $this->system);
		$seed->withInvitation(function ($token, $bearer, $record) use ($seed, $typed, $id, $inventory, $bytes, $cert, $lan, $role): void {
			$material = JoinProof::material($seed, $record, $typed);
			$begin = $this->requestTo($seed, 'POST', '/fleet/join/begin', $bearer, ['token_id'=>$token]);
			if (($begin['role'] ?? null) !== $role || !is_int($begin['time'] ?? null) || abs(time() - $begin['time']) > 300
				|| !is_string($begin['controller_wg_pub'] ?? null) || !TextFormat::Key32->accepts($begin['controller_wg_pub'])
				|| !is_string($begin['challenge'] ?? null) || !TextFormat::Key32->accepts($begin['challenge'])) {
				throw new RuntimeException('The controller role must match the role you reviewed, the clocks must agree and the challenge must be valid.');
			}
			$pair = sodium_crypto_box_keypair();
			$pub = sodium_crypto_box_publickey($pair);
			$nonce = random_bytes(32);
			$challenge = base64_decode($begin['challenge'], true);
			$result = $this->requestTo($seed, 'POST', '/fleet/join/enroll', $bearer, ['token_id'=>$token,'nonce'=>base64_encode($nonce),
				'node_wg_pub'=>base64_encode($pub),'proof'=>JoinProof::exchange($material,$challenge,$nonce,$token,$pub,$seed->fingerprint,$role),'inventory'=>$inventory]);
			if (!is_string($result['enrollment_id'] ?? null) || !preg_match('/\Ae-[a-z0-9]{16,40}\z/',
				$result['enrollment_id'])) throw new RuntimeException('Invalid Fleet enrollment receipt.');
			$this->files->write(['version'=>1,'stage'=>'awaiting approval','digest'=>hash('sha256',$bytes),'id'=>$id,'eid'=>$result['enrollment_id'],
				'role'=>$role,'started'=>time(),'fingerprint'=>$cert->fingerprint,'lan'=>$lan,'key'=>base64_encode(sodium_crypto_box_secretkey($pair)),
				'material'=>base64_encode($material),'controller_key'=>$begin['controller_wg_pub'],
				'code'=>JoinProof::code($pub,base64_decode($begin['controller_wg_pub'],true),$challenge,$nonce)]);
		});
	}

	private static function inventory(DOMDocument $doc, SystemFacts $system): array {
		$xp = new DOMXPath($doc);
		try {
			$serial = trim($system->kenvOrNull('smbios.system.serial') ?? '');
		} catch (RuntimeException) {
			$serial = '';
		}
		$version = is_file('/etc/version') ? trim((string)file_get_contents('/etc/version', length: 128)) : '';
		$fields = ['serial'=>$serial,'hostname'=>$xp->evaluate('string(/freesense/system/hostname)'),'version'=>$version,
			'instance_id'=>$xp->evaluate('string(/freesense/cloudinit/instance_id)'),'platform'=>php_uname('m')];
		foreach ($fields as $value) {
			if (strlen($value) > 255 || !preg_match('/\A[\x20-\x7e]*\z/', $value)) throw new RuntimeException('Invalid local Fleet inventory.');
		}
		return $fields;
	}

	private function pending(): array {
		return $this->files->journal() ?? throw new RuntimeException('No Fleet enrollment is pending.');
	}

	/** Only an explicitly unattended Factory handoff may initiate an enrollment at boot. */
	public function automatic(): void {
		if (!file_exists($this->files->seed)) return;
		$this->exclusive(function (): void {
			$bytes = $this->files->read($this->files->seed);
			if ($bytes === null) return;
			$record = json_decode($bytes, true, 8, JSON_THROW_ON_ERROR);
			if (($record['mode'] ?? null) !== 'unattended' || ($record['auto_join'] ?? null) !== true || ($record['role'] ?? 'monitor') !== 'monitor') return;
			$journal = $this->files->journal();
			if ($journal !== null) {
				if (($journal['role'] ?? 'monitor') === 'monitor' && hash_equals($journal['digest'], hash('sha256', $bytes))) $this->resumeLocked();
				return;
			}
			if ($this->files->identity() !== null || MonitorAccess::membership($this->store->document()) !== null) return;
			if (hash_equals(hash('sha256', $bytes), $this->files->read($this->files->directory . '/auto-paused') ?? '')) return;
			$this->requestLocked(null, 'monitor');
		});
	}

	public function compare(): string {
		return $this->pending()['code'];
	}

	/** Returns true when this call installed the membership into the configuration (the web path then settles on the next call). */
	public function resume(): bool {
		return $this->exclusive($this->resumeLocked(...));
	}

	private function resumeLocked(): bool {
		$installed = false;
		$p = $this->pending();
		$member = MonitorAccess::membership($this->store->document());
		if ($member !== null) {
			$this->recoverCommit($member, $p);
			return false;
		}
		$seed = $this->checkedSeed($p, $p['stage'] === 'completing' ? $p['started'] : time());
		$seed->withInvitation(function ($token, $bearer) use ($p, $seed, &$installed): void {
			$reply = $this->requestTo($seed,'GET','/fleet/join/status/' . $p['eid'],$bearer);
			$state = $reply['state'] ?? null;
			if ($state === 'pending') return;
			if ($state !== 'approved' && !($state === 'joined' && $p['stage'] === 'completing')) {
				throw new RuntimeException('Enrollment was declined, withdrawn or completed elsewhere. Cancel the local request.');
			}
			$doc = $this->store->document();
			MonitorAccess::preflight($doc, $p['id']);
			$this->requireLocalCertificate($doc, $p);
			if ($p['stage'] !== 'completing') {
				$p['secret'] = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
				$p['stage'] = 'completing';
				$this->files->write($p);
			}
			$key = 'fsk_' . $p['id'] . '_' . $p['secret'];
			$reply = $this->requestTo($seed,'POST','/fleet/join/complete',$bearer,['enrollment_id'=>$p['eid'],'api_key'=>$key,
				'proof'=>JoinProof::completion(base64_decode($p['material'],true),$p['eid'],$key),'node_cert_sha256'=>$p['fingerprint']]);
			$membership = EnrollmentReply::verify($reply, $p['controller_key'], $p['role'] ?? 'monitor');
			$public = ['node'=>$membership['node'],'controller'=>'https://' . $seed->authority,'role'=>$membership['role'],'transport'=>$seed->transport,
				'overlay_address'=>$membership['overlay'],'controller_overlay'=>substr($membership['allowed_ip'],0,-4)];
			$hash = hash('sha256', $p['secret']);
			$identity = ['version'=>1,'key_id'=>$p['id'],'verifier'=>$hash,'local_private_key'=>$p['key'],'local_fingerprint'=>$p['fingerprint'],
				'controller_fingerprint'=>$seed->fingerprint,'membership'=>$membership];
			$path = $this->files->directory . '/identity.json';
			$encoded = json_encode($identity, JSON_THROW_ON_ERROR);
			$old = $this->files->read($path);
			if ($old !== null && !hash_equals($old,$encoded)) throw new RuntimeException('The saved Fleet identity differs.');
			if ($old === null) PrivateFile::replace($path,$encoded);
			$this->edit(function (DOMDocument $doc) use ($p,$public,$hash): void {
				$this->requireLocalCertificate($doc, $p);
				MonitorAccess::install($doc,$public,$p['id'],$hash);
			});
			$installed = true;
			if ($this->editor === null) $this->files->finish($p['digest']);
		});
		return $installed;
	}

	private function requireLocalCertificate(DOMDocument $doc, array $p): void {
		[$lan] = InterfaceBinding::forRole($doc, 'lan')->configuredStaticIpv4();
		if ($lan !== $p['lan'] || ServerCertificate::forAddress($this->files->directory . '/node-tls',$lan)->fingerprint !== $p['fingerprint']) {
			throw new RuntimeException('The enrolled node TLS identity or LAN assignment changed.');
		}
	}

	private function checkedSeed(array $p, int $now): FactorySeed {
		$seed = $this->files->read($this->files->seed);
		if ($seed === null || !hash_equals($p['digest'],hash('sha256',$seed))) throw new RuntimeException('The pending Factory seed changed.');
		return FactorySeed::parse($seed,$now);
	}

	private function recoverCommit(array $member, #[\SensitiveParameter] array $p): void {
		$identity = $this->files->identity();
		if ($identity === null || $p['stage'] !== 'completing' || $member['id'] !== $p['id'] || $member['id'] !== $identity['key_id']
			|| $member['public']['role'] !== ($identity['membership']['role'] ?? 'monitor') || $member['public']['role'] !== ($p['role'] ?? 'monitor')
			|| $member['public']['node'] !== $identity['membership']['node'] || !hash_equals($identity['verifier'],hash('sha256',$p['secret']))) {
			throw new RuntimeException('The pending Fleet membership conflicts with the installed identity.');
		}
		MonitorAccess::requireCredential($this->store->document(), $member['id'], $identity['verifier']);
		$this->files->finish($p['digest']);
	}

	public function cancel(): void {
		$this->exclusive(function (): void {
			$p = $this->pending();
			if ($p['stage'] === 'completing' || MonitorAccess::membership($this->store->document()) !== null) throw new RuntimeException('Resume the approved enrollment before leaving.');
			$seed = $this->checkedSeed($p,$p['started']);
			$seed->withInvitation(fn($id,$bearer) => $this->requestTo($seed,'POST','/fleet/join/abort',$bearer,['enrollment_id'=>$p['eid']]));
			PrivateFile::replace($this->files->directory . '/auto-paused', $p['digest']);
			$this->files->remove($this->files->pending);
		});
	}

	public function discard(): void {
		$this->exclusive(function (): void {
			$p = $this->pending();
			if (MonitorAccess::membership($this->store->document()) !== null) throw new RuntimeException('Resume the committed Fleet membership before leaving.');
			$identity = $this->files->identity();
			if ($identity !== null) {
				if ($p['stage'] !== 'completing' || $identity['key_id'] !== $p['id']
					|| !hash_equals($identity['verifier'],hash('sha256',$p['secret']))) throw new RuntimeException('The pending identity belongs to another enrollment.');
				$this->files->remove($this->files->directory . '/identity.json');
			}
			$this->files->finish($p['digest']);
		});
	}

	public function leave(): void {
		$this->exclusive(function (): void {
			if ($this->files->read($this->files->pending) !== null) {
				// An installed membership whose journal was never retired (a page closed before the settling call) is finished here.
				$member = MonitorAccess::membership($this->store->document()) ?? throw new RuntimeException('Resume or cancel the pending Fleet request first.');
				$this->recoverCommit($member, $this->pending());
			}
			$identity = $this->files->identity() ?? throw new RuntimeException('No local Fleet identity exists.');
			$this->edit(function (DOMDocument $doc) use ($identity): void {
				$member = MonitorAccess::membership($doc);
				if ($member === null) return;
				if ($member['id'] !== $identity['key_id'] || $member['public']['node'] !== $identity['membership']['node']) throw new RuntimeException('Fleet identity ownership changed.');
				MonitorAccess::retire($doc,$member['id'],$identity['verifier']);
				// Disable the durable identity before committing the new XML (also covers interrupted leave).
				PrivateFile::replace($this->files->directory . '/identity.json',json_encode([...$identity,'retiring'=>true],JSON_THROW_ON_ERROR));
			});
			NodeBackup::disable($this->files);
			NodeChangePause::detach($this->files);
			$this->files->remove($this->files->directory . '/users-consent');
			if (is_dir(NodeTransport::NETWORK_RUN)) (new NodeTransport($this->store,NodeTransport::NETWORK_RUN))->stop();
			if (is_dir(NodeTransport::ORIGIN_RUN)) (new NodeTransport($this->store,NodeTransport::ORIGIN_RUN))->disableOrigin();
			if (is_dir(NodeTransport::RUN)) (new NodeTransport($this->store))->stop();
			if ($this->editor === null) $this->files->remove($this->files->directory . '/identity.json');
		});
	}
}
