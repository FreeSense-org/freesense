<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Network\Diagnostics\DiagnosticSources;
use FreeSense\System\RemoteSyslog;
use InvalidArgumentException;

/**
 * A managed controller can claim the remote log servers, their address family and the log categories. The local source
 * address stays with the firewall. The runtime closure activates the new generation through the System logging service.
 */
final class NodeSyslogTemplate {
	private const string TAG = 'fleetsyslog';
	private const array OWNED = ['enable','remoteserver','remoteserver2','remoteserver3','ipproto','logall',...RemoteSyslog::CATEGORIES];

	public static function release(DOMDocument $doc): void { TemplateReceipt::release($doc,self::TAG); }

	public static function desired(mixed $enable,mixed $servers,mixed $ipproto,mixed $contents): array {
		$settings = RemoteSyslog::fromFields(['enable'=>$enable,'servers'=>$servers,'sourceip'=>'','ipproto'=>$ipproto,'contents'=>$contents]);
		return ['enable'=>$settings->enable,'servers'=>$settings->servers,'ipproto'=>$settings->ipproto,'contents'=>$settings->contents];
	}

	private static function read(DOMDocument $doc): array {
		$sections = (new DOMXPath($doc))->query('/freesense/syslog');
		if ($sections->length > 1) throw new DomainException('The local logging configuration is ambiguous.');
		$fields = [];$conflict = false;$seen = [];
		foreach ($sections->item(0)?->childNodes ?? [] as $field) {
			if (!$field instanceof DOMElement || !in_array($field->tagName,self::OWNED,true)) continue;
			if (isset($seen[$field->tagName]) || $field->namespaceURI !== null || $field->attributes->length || $field->childElementCount) $conflict = true;
			$seen[$field->tagName] = true;$fields[] = $field;
		}
		try { $values = self::desired(...array_values(self::values($doc))); }
		catch (InvalidArgumentException) {
			$conflict = true;$values = ['enable'=>false,'servers'=>[],'ipproto'=>'ipv4','contents'=>[]];
		}
		return [$fields,$conflict,$values];
	}

	private static function values(DOMDocument $doc): array {
		$local = RemoteSyslog::fromDocument($doc);
		return ['enable'=>$local->enable,'servers'=>$local->servers,'ipproto'=>$local->ipproto,'contents'=>$local->contents];
	}

	public static function snapshot(DOMDocument $doc,string $node): array {
		try { [$fields,$conflict,$values] = self::read($doc); }
		catch (InvalidArgumentException) {
			$fields = [];$conflict = true;$values = ['enable'=>false,'servers'=>[],'ipproto'=>'ipv4','contents'=>[]];
		}
		return $values + TemplateReceipt::observation($doc,$node,self::TAG,$fields,$conflict);
	}

	/** @param ?Closure(DOMDocument):array $bindings live source addresses; read only when a local source is configured */
	public static function commit(DOMDocument $doc,string $before,Closure $save,string $node,array $body,Closure $runtime,?Closure $bindings = null): array {
		$keys = array_keys($body);sort($keys);
		if ($keys !== ['contents','enable','ipproto','operation','revision','servers','template']) throw new InvalidArgumentException('Invalid Fleet logging request.');
		$desired = self::desired($body['enable'],$body['servers'],$body['ipproto'],$body['contents']);
		return TemplateReceipt::commit($doc,$before,$save,static function() use($doc,$node,$body,$desired,$bindings): array {
			$prior = self::snapshot($doc,$node);
			$request = TemplateReceipt::authorize($doc,self::TAG,$prior,$body);
			if ($request === null) return $prior;
			$local = RemoteSyslog::fromDocument($doc);
			$live = $desired['enable'] && $local->sourceip !== '' ? ($bindings ?? static fn(DOMDocument $d): array => (new DiagnosticSources())->bindings($d,true))($doc) : [];
			RemoteSyslog::replace($doc,RemoteSyslog::draft($doc)['revision'],$desired + ['sourceip'=>$local->sourceip],$live);
			[$fields] = self::read($doc);
			TemplateReceipt::record($doc,$node,self::TAG,$fields,$body,$request);
			return self::snapshot($doc,$node);
		},$runtime);
	}
}
