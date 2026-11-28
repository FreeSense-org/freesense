<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Guard the existing base syslogd and the one owned include beside its existing local sinks. */
final class RemoteSyslogRuntime {
	public function __construct(private ProcessFacts $processes = new SystemInfo(), private NetworkFacts $network = new SystemInfo()) {}

	public const string FILE = '/usr/local/etc/syslog.d/freesense-remote.conf';
	public const string RUN = '/var/run/freesense-remote-syslog';
	private const string BASE = "# FreeSense remote logging inactive\n";

	private static function read(string $file,int $limit=65536): ?string {
		$value = PrivateFile::read($file,$limit);
		if ($value !== null) {
			$stat = lstat($file);
			if ($stat['gid'] !== 0 || $stat['nlink'] !== 1) throw new RuntimeException('Unsafe System logging artifact.');
		}
		return $value;
	}

	private static function body(RemoteSyslogGeneration $generation): string {
		return '# FreeSense remote logging '.$generation->id."\n".$generation->policy()->config
			."!*\n+*\n:*\n*.none\t".self::RUN."/proof\n";
	}

	private static function runState(): ?array {
		$json = self::read(self::RUN.'/current.json');
		if ($json === null) return null;
		$data = json_decode($json,true,flags:JSON_THROW_ON_ERROR);
		if (!is_array($data) || array_keys($data)!==['boot','generation'] || !KernelBoot::valid($data['boot'])) throw new RuntimeException('Invalid System logging runtime state.');
		return ['boot'=>$data['boot'],'generation'=>$data['generation'] === null ? null : RemoteSyslogGeneration::fromRecord($data['generation'])];
	}

	private static function allowed(?string $body,array $generations): bool {
		if ($body === null || $body === self::BASE) return true;
		foreach ($generations as $generation) if ($generation !== null && $body === self::body($generation)) return true;
		return false;
	}

	/** Sourced by stock rc.subr, including on boot before any network permission is re-applied. Never acquire the config lock here. */
	public function rcFlags(?RemoteSyslogGeneration $active,?RemoteSyslogGeneration $pending,Closure $validate): array {
		$body = self::read(self::FILE);
		if ($body === null || $body === self::BASE) return [];
		return (new PrivateServiceState(self::RUN))->exclusive(static function () use ($active,$pending,$validate): array {
			$body = self::read(self::FILE);
			$live = self::runState();
			if ($body === null || $body === self::BASE) return [];
			$off=RemoteSyslogGeneration::off();
			if (!self::allowed($body,[$active,$pending,$off])) throw new DomainException('The remote logging include has an unapproved owner.');
			if ($live !== null && $live['boot'] === KernelBoot::current()) {
				$current = $live['generation'];
				if ($current === null || self::body($current) !== $body) throw new DomainException('The remote logging files disagree.');
				$proposal=$current->id!==$active?->id && $current->id!==$off->id;
				if (!$proposal || self::changing()) {
					try {
						$validate($current);
						return $current->policy()->bindArgs;
					} catch (\InvalidArgumentException|DomainException|RuntimeException) {
						// A source that lost its address must not fall back to an anonymous UDP socket.
					}
				}
			}
			PrivateFile::replace(self::FILE,self::BASE);
			return [];
		});
	}

	/** A second stock start cannot activate a proposal whose approving process has exited. */
	private static function changing(): bool {
		$lock=fopen(self::RUN.'/transition.lock','ce');
		if ($lock===false) throw new RuntimeException('Cannot check remote logging activation.');
		try {
			$wouldBlock=0;
			if (flock($lock,LOCK_EX|LOCK_NB,$wouldBlock)) return false;
			if ($wouldBlock===1) return true;
			throw new RuntimeException('Cannot verify the remote logging activation lock.');
		} finally { fclose($lock); }
	}

	private function process(): ?array {
		$file='/var/run/syslog.pid';
		clearstatcache(true,$file);
		$stat=@lstat($file);
		if ($stat===false) return null;
		if ($stat['uid']!==0 || $stat['nlink']!==1 || ($stat['mode']&0170022)!==0100000) throw new DomainException('The stock syslog PID file is not owned by System.');
		$lookup=new ProcessLookup($this->processes);
		$found=$lookup->locked($file,['real_user'=>'root','comm'=>'syslogd']);
		if ($found===null) {
			$record=$this->processes->pidfile($file);
			if ($record!==null && !$record['locked']) return null;
			throw new DomainException('The stock syslog PID is unavailable or foreign.');
		}
		if ($found['path']!=='/usr/sbin/syslogd') throw new DomainException('The running System logger has an unexpected executable.');
		$args=$found['args'];
		if (array_shift($args)!=='/usr/sbin/syslogd') throw new DomainException('The stock syslog arguments cannot be verified.');
		return ['pid'=>$found['pid'],'args'=>$args];
	}

	private static function baseArgs(array $actual,array $bind): ?array {
		if ($bind && array_slice($actual,-count($bind)) !== $bind) return null;
		$base = $bind ? array_slice($actual,0,-count($bind)) : $actual;
		$secure=0;
		for ($i=0;$i<count($base);++$i) {
			if ($base[$i]==='-s') { ++$secure; continue; }
			if ($base[$i]==='-c') continue;
			if ($base[$i]==='-l' && preg_match('~\A/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\z~',$base[++$i]??'') && !str_contains($base[$i],'..')) continue;
			return null;
		}
		return $secure === 1 ? $base : null;
	}

	/** @return list<array<string,mixed>> the listening sockets of the root syslogd with this pid; empty when the kernel query fails */
	private function socketRows(int $pid,string $family): array {
		try {
			$sockets=$this->network->sockets($family);
		} catch (RuntimeException) {
			return [];
		}
		return array_values(array_filter($sockets,static fn(array $socket): bool => $socket['user']==='root' && $socket['command']==='syslogd' && $socket['pid']===$pid
			&& ($socket['listening'] ?? !($socket['connected'] ?? true)) === true));
	}

	private function sockets(int $pid,array $bind): bool {
		$local=array_column($this->socketRows($pid,'unix'),'local');
		if (!in_array('/var/run/log',$local,true) || !in_array('/var/run/logpriv',$local,true)) return false;
		if (!$bind) return true;
		$ip=trim($bind[2],'[]');
		$v4=$bind[0]==='-4';
		foreach ($this->socketRows($pid,$v4?'inet':'inet6') as $row) {
			if ($row['proto']===($v4?'udp4':'udp6') && $row['local']['port']===514 && $row['local']['address']===$ip) return true;
		}
		return false;
	}

	private function requireVacantLocalSockets(): void {
		try {
			$sockets=$this->network->sockets('unix');
		} catch (RuntimeException) {
			throw new RuntimeException('Cannot verify the owners of the local logging sockets.');
		}
		foreach ($sockets as $socket) {
			if ($socket['connected']===false && in_array($socket['local'],['/var/run/log','/var/run/logpriv'],true)) {
				throw new DomainException('A process still owns a stock local logging socket.');
			}
		}
	}

	private function loaded(int $pid,RemoteSyslogGeneration $generation): bool {
		if (self::read(self::RUN.'/proof',256)!==$generation->id."\n") return false;
		foreach ($this->processes->holders(self::RUN.'/proof') as $holder) {
			if ($holder['pid']===$pid && $holder['comm']==='syslogd') return true;
		}
		return false;
	}

	public function matches(?RemoteSyslogGeneration $generation): bool {
		$body=self::read(self::FILE);
		if ($generation===null) return $body===null || $body===self::BASE || $this->matches(RemoteSyslogGeneration::off());
		if ($body!==self::body($generation)) return false;
		$live=self::runState();
		if ($live===null || $live['boot']!==KernelBoot::current() || $live['generation']?->id!==$generation->id) return false;
		$p=$this->process();
		$bind=$generation->policy()->bindArgs;
		return $p!==null && self::baseArgs($p['args'],$bind)!==null && $this->sockets($p['pid'],$bind) && $this->loaded($p['pid'],$generation);
	}

	/** Only the approval selected by the locked journal may be staged or restored. */
	public function change(?RemoteSyslogGeneration $from,RemoteSyslogGeneration $to,bool $recover=false): void {
		$directory=dirname(self::FILE);
		clearstatcache(true,$directory);
		$stat=@lstat($directory);
		if ($stat===false || realpath($directory)!==$directory || $stat['uid']!==0
			|| ($stat['mode']&0170022)!==0040000) throw new DomainException('The stock syslog include directory is unsafe.');
		$state=new PrivateServiceState(self::RUN);
		$lock=fopen(self::RUN.'/transition.lock','ce');
		if ($lock===false) throw new RuntimeException('Cannot open remote logging activation lock.');
		try {
			if (!flock($lock,LOCK_EX)) throw new RuntimeException('Cannot lock remote logging activation.');
			$this->changeLocked($state,$from,$to,$recover);
		} finally { fclose($lock); }
	}

	private function changeLocked(PrivateServiceState $state,?RemoteSyslogGeneration $from,RemoteSyslogGeneration $to,bool $recover): void {
		$main=file_get_contents('/etc/syslog.conf',length:131073);
		if (!is_string($main) || strlen($main)>131072 || preg_match_all('~^\h*include\h+/usr/local/etc/syslog\.d\h*(?:\#[^\n]*)?$~m',
			$main)!==1) throw new DomainException('The stock syslog configuration must include the local syslog.d directory once.');
		if ($this->matches($to)) return;
		$old=self::read(self::FILE);
		if (!self::allowed($old, $recover ? [$from,$to,RemoteSyslogGeneration::off()]
			: [$from,RemoteSyslogGeneration::off()])) throw new DomainException('The remote logging include differs from the approved generation.');
		$p=$this->process();
		$before=$from?->policy()->bindArgs ?? [];
		$after=$to->policy()->bindArgs;
		$base=null;
		foreach ([$before,...($recover ? [$after,[]] : [])] as $candidate) {
			if ($p!==null && ($base=self::baseArgs($p['args'],$candidate))!==null) break;
		}
		if ($p===null && !$recover || $p!==null && $base===null) throw new DomainException('The stock syslog service is stopped or its arguments changed.');
		if ($p===null) $this->requireVacantLocalSockets();
		if (!$recover && $from!==null && !$this->matches($from)) throw new DomainException('The running logger differs from its confirmed generation.');
		if ($p!==null && !$this->sockets($p['pid'],[])) throw new DomainException('The stock local logging sockets are unavailable.');
		$state->exclusive(static function() use ($old,$to): void {
			if (self::read(self::FILE)!==$old) throw new DomainException('Remote logging changed during activation.');
			self::read(self::RUN.'/proof',256);
			PrivateFile::replace(self::RUN.'/proof',$to->id."\n");
			PrivateFile::replace(self::RUN.'/current.json',json_encode(['boot'=>KernelBoot::current(),'generation'=>$to->record()],JSON_THROW_ON_ERROR));
			PrivateFile::replace(self::FILE,self::body($to));
		});
		$verb=$p===null?'start':($p['args']===array_merge($base,$after)?'reload':'restart');
		// Bound the rc script only. FreeBSD timeout otherwise adopts and kills its daemonized children.
		$action=CommandOutput::read(['/usr/bin/timeout','-f','-k','2','18','/etc/rc.d/syslogd',$verb],16384);
		if ($action->exitCode!==0) throw new RuntimeException('The stock syslog service could not apply the requested configuration.');
		for ($i=0;$i<12;++$i) {
			if ($this->matches($to)) {
				$actual=$this->process();
				if ($base===null || $actual!==null && $actual['args']===array_merge($base,$after)) return;
				throw new DomainException('Stock syslog arguments changed during activation.');
			}
			usleep(50000);
		}
		throw new RuntimeException('The stock syslog service did not load the approved logging policy.');
	}
}
