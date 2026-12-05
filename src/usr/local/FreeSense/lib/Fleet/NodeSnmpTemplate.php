<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\Snmp\{SnmpService,SnmpSettings};
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * A managed controller can claim only the SNMP switch, location, contact and read community. Modules, ports, traps and the
 * interfaces SNMP listens on stay local. The community is never reported back, only a keyed digest that lets the controller
 * notice a changed community.
 */
final class NodeSnmpTemplate {
	private const string TAG = 'fleetsnmp';
	private const array OWNED = ['enable','syslocation','syscontact','rocommunity'];

	public static function release(DOMDocument $doc): void { TemplateReceipt::release($doc,self::TAG); }

	public static function proof(string $community): string {
		return $community === '' ? '' : hash_hmac('sha256',$community,'fleet-snmp-community');
	}

	private static function section(DOMDocument $doc): ?DOMElement {
		$sections = (new DOMXPath($doc))->query('/freesense/snmpd');
		if ($sections->length > 1) throw new DomainException('The local SNMP configuration is ambiguous.');
		return $sections->item(0);
	}

	public static function desired(mixed $enable,mixed $location,mixed $contact,mixed $community): array {
		if (!is_bool($enable)) throw new InvalidField('enable','Choose whether SNMP runs.');
		foreach (['syslocation'=>$location,'syscontact'=>$contact] as $field=>$value) {
			if (!is_string($value) || !SnmpSettings::safeText($value) || strlen($value) > 100) throw new InvalidField($field,'Enter plain text of up to 100 bytes.');
		}
		if (!is_string($community) || ($community !== '' && (!SnmpSettings::safeText($community) || !preg_match('/\A[\x21-\x7e]{6,64}\z/',$community) || strtolower($community) === 'public'))) {
			throw new InvalidField('rocommunity','Choose a read community of 6 to 64 characters that is not "public".');
		}
		return ['enable'=>$enable,'syslocation'=>$location,'syscontact'=>$contact,'rocommunity'=>$community];
	}

	private static function read(DOMDocument $doc): array {
		$fields = [];$raw = [];$conflict = false;
		foreach (self::section($doc)?->childNodes ?? [] as $field) {
			if (!$field instanceof DOMElement || !in_array($field->tagName,self::OWNED,true)) continue;
			if (array_key_exists($field->tagName,$raw) || $field->namespaceURI !== null || $field->attributes->length || $field->childElementCount) $conflict = true;
			$fields[] = $field;$raw[$field->tagName] = trim($field->textContent);
		}
		if (isset($raw['enable']) && $raw['enable'] !== '' && !in_array(strtolower($raw['enable']),['true','yes','on','enabled','1'],true)) $conflict = true;
		return [$fields,$conflict,$raw];
	}

	public static function snapshot(DOMDocument $doc,string $node): array {
		[$fields,$conflict,$raw] = self::read($doc);
		$flag = ConfigSection::find($doc,'snmpd')->flag('enable');
		return ['enable'=>$flag,'syslocation'=>$raw['syslocation'] ?? '','syscontact'=>$raw['syscontact'] ?? '','communityproof'=>self::proof($raw['rocommunity'] ?? '')]
			+ TemplateReceipt::observation($doc,$node,self::TAG,$fields,$conflict);
	}

	public static function commit(DOMDocument $doc,string $before,Closure $save,string $node,array $body,?Closure $runtime = null): array {
		$keys = array_keys($body);sort($keys);
		if ($keys !== ['enable','operation','revision','rocommunity','syscontact','syslocation','template']) throw new InvalidArgumentException('Invalid Fleet SNMP request.');
		$desired = self::desired($body['enable'],$body['syslocation'],$body['syscontact'],$body['rocommunity']);
		return TemplateReceipt::commit($doc,$before,$save,static function() use($doc,$node,$body,$desired): array {
			$prior = self::snapshot($doc,$node);
			$request = TemplateReceipt::authorize($doc,self::TAG,$prior,$body);
			if ($request === null) return $prior;
			$current = SnmpSettings::fromDocument($doc);
			$section = ConfigSection::create($doc,'snmpd');
			// Enabling must not open every interface: an unconfigured daemon keeps the page's default binding.
			if (!$current->configured) $section->set('bindip',implode(',',$current->bind));
			$section->setFlag('enable',$desired['enable']);
			$section->set('syslocation',$desired['syslocation']);
			$section->set('syscontact',$desired['syscontact']);
			if ($desired['rocommunity'] !== '') $section->set('rocommunity',$desired['rocommunity']);
			[$fields] = self::read($doc);
			TemplateReceipt::record($doc,$node,self::TAG,$fields,$body,$request);
			return self::snapshot($doc,$node);
		},$runtime ?? static function(DOMDocument $current): bool { (new SnmpService())->apply($current);return true; });
	}
}
