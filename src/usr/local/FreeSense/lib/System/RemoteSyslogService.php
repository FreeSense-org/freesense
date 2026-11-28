<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Diagnostics\DiagnosticSources;
use RuntimeException;
use Throwable;

/** The caller holds the configuration lock for proposals, approvals and recovery. */
final readonly class RemoteSyslogService {
	public function __construct(private ConfigurationStore $store, private Closure $bindings, private Closure $matches, private Closure $change) {}

	public static function forStore(ConfigurationStore $store): self {
		$runtime = new RemoteSyslogRuntime();
		$sources = new DiagnosticSources();
		return new self($store,fn(DOMDocument $doc): array => $sources->bindings($doc,true),$runtime->matches(...),$runtime->change(...));
	}

	private function load(): array {
		$empty = ['active'=>null,'previous'=>null,'pending'=>null];
		$file = $this->store->directory.'/remote-syslog.json';
		$json = PrivateFile::read($file,65536);
		if ($json === null) return $empty;
		try {
			$data = json_decode($json,true,flags:JSON_THROW_ON_ERROR);
			if (array_keys($data)!==array_keys($empty) || $data['active']===null && $data['previous']!==null) throw new RuntimeException();
			foreach ($data as &$value) if ($value!==null) $value=RemoteSyslogGeneration::fromRecord($value);
			return $data;
		} catch (Throwable $error) {
			throw new RuntimeException('Cannot verify the saved remote logging approval.',previous:$error);
		}
	}

	private function save(array $journal): void {
		$data = array_map(static fn(?RemoteSyslogGeneration $value): ?array => $value?->record(),$journal);
		PrivateFile::replace($this->store->directory.'/remote-syslog.json',json_encode($data,JSON_THROW_ON_ERROR)."\n");
	}

	/** Used by the stock rc process during restart inside an already-locked transaction. */
	public function rcFlags(): array {
		$journal = $this->load();
		return (new RemoteSyslogRuntime())->rcFlags($journal['active'],$journal['pending'],function(RemoteSyslogGeneration $value): void {
			if ($value->binding!==null) $value->requireLive($this->live($this->store->document(),$value->settings));
		});
	}

	private function live(DOMDocument $doc, RemoteSyslog $settings): array {
		return $settings->enable && $settings->contents && $settings->sourceip!=='' ? ($this->bindings)($doc) : [];
	}

	public function status(DOMDocument $doc): array {
		$journal=$this->load();
		$current=$journal['active'];
		$settings=$current?->settings ?? RemoteSyslogGeneration::off()->settings;
		$pending=get_object_vars(RemoteSyslog::fromDocument($doc))!==get_object_vars($settings);
		try {
			$current?->requireLive($this->live($doc,$settings));
			$ok=($this->matches)($current);
		} catch (Throwable) { $ok=false; }
		$state=$journal['pending']!==null ? 'pending' : (!$ok ? 'drift' : ($settings->enable && $settings->contents ? 'active' : 'disabled'));
		return ['state'=>$state,'active'=>$current?->id,'pending'=>$pending || $journal['pending']!==null,'canRollback'=>$journal['previous']!==null];
	}

	/** Restore the last committed target before any further mutation; an interrupted proposal has no boot authority. */
	private function recover(array &$journal, DOMDocument $doc): void {
		$off=RemoteSyslogGeneration::off();
		$current=$journal['active'];
		$target=$current ?? $off;
		try { $target->requireLive($this->live($doc,$target->settings)); }
		catch (Throwable) { $target=$off; }
		$from=$journal['pending'] ?? $current;
		if ($journal['pending']!==null && ($this->matches)($current)) $from=$current;
		if ($from!==null && !(($this->matches)($target))) ($this->change)($from,$target,true);
		if ($journal['pending']!==null) {
			$journal['pending']=null;
			$this->save($journal);
		}
	}

	public function start(DOMDocument $doc): array {
		$journal=$this->load();
		$this->recover($journal,$doc);
		return $this->status($doc);
	}

	private function commit(DOMDocument $doc,array $journal,RemoteSyslogGeneration $target): array {
		$before=$journal['active'];
		$off=RemoteSyslogGeneration::off();
		// A previously withdrawn source may be repaired from the verified, local-only generation.
		$native=$before;
		if (!(($this->matches)($before))) {
			if ($before===null || !(($this->matches)($off))) throw new DomainException('The running logger differs from its confirmed generation.');
			$native=$off;
		}
		if ($before?->id===$target->id && ($this->matches)($target) || $before===null && $off->id===$target->id) return $this->status($doc);
		$journal['pending']=$target;
		$this->save($journal);
		try {
			($this->change)($native,$target,false);
		} catch (Throwable $error) {
			try {
				if (!(($this->matches)($native))) ($this->change)($target,$native ?? $off,true);
				$journal['pending']=null;
				$this->save($journal);
			} catch (Throwable $restore) {
				throw new RuntimeException('Remote logging could not restore its confirmed generation. Recovery is pending.',previous:$restore);
			}
			throw $error;
		}
		$journal['pending']=null;
		if ($before?->id!==$target->id) {
			$journal['previous']=$before ?? $off;
			$journal['active']=$target;
		}
		$this->save($journal);
		return $this->status($doc);
	}

	public function apply(DOMDocument $doc,string $revision): array {
		if (!hash_equals(RemoteSyslog::draft($doc)['revision'],$revision)) throw new DomainException('Remote logging settings changed; refresh and review again.');
		$settings=RemoteSyslog::fromDocument($doc);
		$target=RemoteSyslogGeneration::review($settings,$this->live($doc,$settings));
		$journal=$this->load();
		if ($journal['pending']!==null) $this->recover($journal,$doc);
		return $this->commit($doc,$journal,$target);
	}

	public function rollback(DOMDocument $doc,string $active): array {
		$journal=$this->load();
		if ($journal['active']===null || !hash_equals($journal['active']->id,$active)
			|| $journal['previous']===null) throw new DomainException('The previous remote logging generation is unavailable for this approval.');
		if ($journal['pending']!==null) $this->recover($journal,$doc);
		$previous=$journal['previous'];
		$previous->requireLive($this->live($doc,$previous->settings));
		return $this->commit($doc,$journal,$previous);
	}
}
