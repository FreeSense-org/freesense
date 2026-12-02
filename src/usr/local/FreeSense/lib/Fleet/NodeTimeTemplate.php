<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\System\{GeneralApply,GeneralSettings,GeneralSettingsWriter,TimeServers,TimezoneCatalog};
use InvalidArgumentException;

/** The pinned time template owns only System timezone and ordered upstream names. Local NTP service policy retains its owner. */
final class NodeTimeTemplate {
	private const string TAG='fleettime';
	public const int LIMIT=5;

	public static function release(DOMDocument $doc): void { TemplateReceipt::release($doc,self::TAG); }

	public static function desired(mixed $zone,mixed $servers): array {
		if (!is_string($zone) || !(new TimezoneCatalog())->contains($zone) || (!in_array($zone,timezone_identifiers_list(),true) && $zone!=='Etc/UTC')) {
			throw new \FreeSense\Validation\InvalidField('timezone','Choose an installed time zone.');
		}
		if (!is_array($servers) || !array_is_list($servers) || !$servers || count($servers)>self::LIMIT) throw new \FreeSense\Validation\InvalidField('timeservers','Choose one to five NTP servers.');
		return ['timezone'=>$zone,'timeservers'=>TimeServers::validated($servers)->hosts];
	}

	private static function read(DOMDocument $doc): array {
		$xp=new DOMXPath($doc);
		$systems=$xp->query('/freesense/system');
		if ($systems->length!==1) throw new DomainException('The local System configuration is ambiguous.');
		$fields=[];$raw=[];$conflict=$xp->query('/freesense/ntpd')->length>1;
		foreach ($systems->item(0)->childNodes as $field) {
			if (!$field instanceof DOMElement || !in_array($field->tagName,['timezone','timeservers'],true)) continue;
			if (array_key_exists($field->tagName,$raw) || $field->namespaceURI!==null || $field->attributes->length || $field->childElementCount) $conflict=true;
			$fields[]=$field;$raw[$field->tagName]=trim($field->textContent);
		}
		foreach ($xp->query('/freesense/ntpd/*[self::prefer or self::noselect or self::ispool or self::ispeer or self::isauth]') as $field) {
			if (trim($field->textContent)!=='') $conflict=true;
			$fields[]=$field;
		}
		$zone=$raw['timezone'] ?? GeneralSettings::DEFAULT_TIMEZONE;
		$servers=preg_split('/\s+/',trim($raw['timeservers'] ?? TimeServers::DEFAULT),-1,PREG_SPLIT_NO_EMPTY);
		try { $values=self::desired($zone,$servers); }
		catch (InvalidArgumentException) {
			$conflict=true;$values=['timezone'=>null,'timeservers'=>[]];
		}
		return [$systems->item(0),$fields,$conflict,$values];
	}

	public static function snapshot(DOMDocument $doc,string $node): array {
		[, $fields,$conflict,$values]=self::read($doc);
		return $values+TemplateReceipt::observation($doc,$node,self::TAG,$fields,$conflict);
	}

	public static function commit(DOMDocument $doc,string $before,Closure $save,string $node,array $body,?Closure $runtime=null): array {
		$keys=array_keys($body);sort($keys);
		if ($keys!==['operation','revision','template','timeservers','timezone']) throw new InvalidArgumentException('Invalid Fleet time request.');
		$desired=self::desired($body['timezone'],$body['timeservers']);
		return TemplateReceipt::commit($doc,$before,$save,static function() use($doc,$node,$body,$desired): array {
			[$system]=self::read($doc);
			$prior=self::snapshot($doc,$node);
			$request=TemplateReceipt::authorize($doc,self::TAG,$prior,$body);
			if ($request===null) return $prior;
			(new GeneralSettingsWriter())->writeTime($doc,$system,$desired['timezone'],TimeServers::validated($desired['timeservers']));
			[, $fields]=self::read($doc);
			TemplateReceipt::record($doc,$node,self::TAG,$fields,$body,$request);
			return self::snapshot($doc,$node);
		},$runtime ?? static fn(DOMDocument $current): bool => (new GeneralApply())->applyTime($current),verifyBeforeSave:true);
	}
}
