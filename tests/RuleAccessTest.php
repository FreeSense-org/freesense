<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Http\FormError;
use FreeSense\Http\Firewall\RuleAccess;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function verifyRuleAccess(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}

$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$header = 'Bearer fsk_012345abcdef_' . $secret;
$hash = hash('sha256', $secret);
$config = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>'
	. '<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1></interfaces>'
	. '<system><user><name>operator</name><priv>page-system-restapi-keys</priv><priv>api-firewall-rules-opt1-write</priv></user></system>'
	. '<restapi><enable/><apitoken><id>012345abcdef</id><hash>' . $hash . '</hash><username>operator</username>'
	. '<scopes>firewall.rules:write</scopes></apitoken></restapi></freesense>';
$identity = static fn(DOMDocument $document): ApiIdentity => ApiIdentity::authenticate($document, $header, time());
$dir = sys_get_temp_dir() . '/fs-rule-access-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save($config);
	$catalog = new StoredPolicy($store);
	$row = ['enabled' => true, 'action' => 'block', 'source' => 'any', 'destination' => 'any'];
	$local = ['enabled'=>true, 'action'=>'pass', 'traffic'=>'local-in', 'interface'=>'opt1', 'source'=>'link',
		'destination'=>'224.0.0.251', 'protocol'=>'udp', 'destination_port'=>5353];
	$draft = $catalog->replace($catalog->read()['revision'], [$row, $row + ['interface' => 'opt1'], $row + ['interface' => 'wan'], $local]);
	$user = $identity($store->document());
	verifyRuleAccess($user->allows(ApiPermission::EditRules) && $user->ruleRoles(false) === ['opt1'], 'Scoped writer cannot access own draft');
	$visible = RuleAccess::draft($store->document(), $user);
	verifyRuleAccess($visible['rules'] === [$draft['rules'][1]] && $visible['editable_roles'] === ['opt1'], 'Read leaked foreign rows');
	$own = $visible['rules'][0];
	foreach ([[$row], [$local], [array_replace($draft['rules'][3], ['traffic'=>'transit'])], [array_replace($own,['interface'=>'wan'])],
		[array_replace($draft['rules'][0], ['interface'=>'opt1'])], [array_replace($own, ['id'=>str_repeat('a',32)])],
		[array_replace($own, ['gateway_group'=>str_repeat('f',32), 'gateway_unavailable'=>'fallback'])],
		[array_replace($own, ['gateway_group'=>''])],
		[array_replace($own, ['gateway'=>'wan4','gateway_unavailable'=>'fallback'])], [array_replace($own, ['gateway'=>''])],
		[array_replace($own, ['gateway_unavailable'=>'skip'])]] as $attempt) {
		$before = $store->read();
		try {
			RuleAccess::save($store, $visible['revision'], $attempt, $identity);
			throw new RuntimeException('Accepted an unauthorized scoped write');
		} catch (FormError $error) {
			verifyRuleAccess($error->status === 403 && $store->read() === $before, 'Denied write changed state');
		}
	}
	$own['enabled'] = false;
	unset($own['interface']);
	$saved = RuleAccess::save($store, $visible['revision'], [$own], $identity);
	verifyRuleAccess(count($saved['rules']) === 1 && $saved['rules'][0]['interface'] === 'opt1', 'Blind edit lost its role');
	$fresh = $catalog->read();
	verifyRuleAccess([$fresh['rules'][0], $fresh['rules'][2]] === [$draft['rules'][0], $draft['rules'][2]], 'Save changed protected rows');

	$oldXml = $store->read();
	$store->save(str_replace('</user>', '<priv>api-firewall-rules-wan-write</priv></user>', $oldXml));
	try {
		RuleAccess::save($store, $saved['revision'], [], $identity);
		throw new RuntimeException('Old scoped draft deleted newly accessible rows');
	} catch (DomainException) {
		verifyRuleAccess($catalog->read() === $fresh, 'Stale scope conflict changed policy');
	}
	$store->save($oldXml);
	$deleted = RuleAccess::save($store, $saved['revision'], [], $identity);
	verifyRuleAccess($deleted['rules'] === [] && $catalog->read()['rules'] === [$draft['rules'][0], $draft['rules'][2], $draft['rules'][3]], 'Scoped delete touched hidden rows');
	$store->save(str_replace('</user>', '<priv>api-firewall-rules-read</priv></user>', $oldXml));
	$mixed = RuleAccess::draft($store->document(), $identity($store->document()));
	verifyRuleAccess($mixed['rules'] === $fresh['rules'] && $mixed['editable_roles'] === ['opt1'], 'Global reader cannot distinguish scoped writes');
	$store->save(str_replace('firewall.rules:write</scopes>', 'status:read</scopes>', $oldXml));
	verifyRuleAccess(!$identity($store->document())->allows(ApiPermission::FirewallRules), 'Area-scoped key gained access to another area');

	$store->save($oldXml);
	$group = $store->editDocument(static function (DOMDocument $doc) use ($store): string {
		$gateway = \FreeSense\Network\Routing\StaticRouting::saveGateway($doc,\FreeSense\Network\Routing\StaticRouting::draft($doc)['revision'],null,
			['name'=>'LanGateway','enabled'=>true,'role'=>'lan','address'=>'192.0.2.2'])['id'];
		$id = \FreeSense\Network\Gateways\GatewayGroups::save($doc,\FreeSense\Network\Gateways\GatewayGroups::draft($doc)['revision'],null,
			['name'=>'SiteGroup','members'=>[['gateway'=>$gateway,'tier'=>1]]])['id'];
		$generation = \FreeSense\Network\Gateways\GatewayGroupGeneration::candidate($doc,\FreeSense\Network\Gateways\GatewayGroups::draft($doc)['revision']);
		$journal = new \FreeSense\Network\Gateways\GatewayGroupJournal($store->directory);
		$journal->update($journal->read()['revision'],static fn() => $generation);
		$receipt = new \FreeSense\Network\Routing\StaticRouteReceipt($store->directory);
		$receipt->save(['boot'=>'100.0','active'=>['definitions'=>\FreeSense\Network\Routing\StaticRouting::definitions($doc),'routes'=>[],
			'gateways'=>[$gateway=>$generation->gateways[$gateway]['link']]],'previous'=>null,'owned'=>[],'pending'=>null]);
		return $id;
	});
	$ordinary = $row + ['interface'=>'opt1'];
	$bound = array_replace($ordinary,['action'=>'pass','gateway_group'=>$group,'gateway_unavailable'=>'fallback']);
	$directId = \FreeSense\Network\Routing\StaticRouting::definitions($store->document())['gateways'][0]['id'];
	$direct = array_replace($ordinary,['action'=>'pass','gateway'=>$directId,'gateway_unavailable'=>'skip']);
	$individual = $catalog->replace($catalog->read()['revision'],[$ordinary,$direct]);
	$scoped = RuleAccess::draft($store->document(),$identity($store->document()));
	$blind = $individual['rules'][1]; unset($blind['gateway'],$blind['gateway_unavailable']);
	try {
		RuleAccess::save($store,$scoped['revision'],[$blind],$identity);
		throw new RuntimeException('Scoped edit changed the independently approved gateway.');
	} catch (FormError $error) {
		verifyRuleAccess($error->status === 403,'Scoped individual gateway edit returned the wrong status');
	}
	RuleAccess::save($store,$scoped['revision'],[],$identity);
	verifyRuleAccess($catalog->read()['rules'] === [$individual['rules'][1]],'Scoped clear removed an individual gateway rule');
	$result = $catalog->replace($catalog->read()['revision'],[$ordinary,$bound]);
	$scoped = RuleAccess::draft($store->document(),$identity($store->document()));
	verifyRuleAccess(count($scoped['rules']) === 2, 'A scoped reader lost visibility of a bound rule');
	try {
		RuleAccess::save($store,$scoped['revision'],[$result['rules'][1]],$identity);
		throw new RuntimeException('Scoped writer moved or replaced a bound rule');
	} catch (FormError $error) {
		verifyRuleAccess($error->status === 403, 'Bound rule mutation returned the wrong error');
	}
	RuleAccess::save($store,$scoped['revision'],[], $identity);
	verifyRuleAccess($catalog->read()['rules'] === [$result['rules'][1]], 'Scoped save dropped a bound rule');
	$adminXml = str_replace('</user>', '<priv>page-firewall-rules</priv><priv>page-firewall-rules-edit</priv></user>', $store->read());
	$store->save($adminXml);
	verifyRuleAccess($identity($store->document())->ruleRoles(true) === null,'Fixture does not have global rule access');
	$savedRule = $catalog->read()['rules'][0];
	$before = $catalog->read()['revision'];
	try {
		RuleAccess::save($store,$before,[array_replace($savedRule,['family'=>'inet6'])],$identity);
		throw new RuntimeException('Global writer assigned a group from a different family');
	} catch (InvalidArgumentException) {
		verifyRuleAccess($catalog->read()['revision'] === $before,'Wrong-family write changed the rules');
	}
	$savedRule['gateway_group'] = '';
	unset($savedRule['gateway_unavailable']);
	$cleared = RuleAccess::save($store,$before,[$savedRule],$identity);
	verifyRuleAccess(!isset($cleared['rules'][0]['gateway_group']),'Explicit default routing did not clear the group');

	foreach (['<readonly/>','<priv>user-config-readonly</priv>'] as $restriction) {
		$xml = $restriction === '<readonly/>' ? str_replace('</apitoken>', $restriction . '</apitoken>', $oldXml)
			: str_replace('</user>', $restriction . '</user>', $oldXml);
		$store->save($xml);
		$limited = $identity($store->document());
		verifyRuleAccess($limited->ruleRoles(false) === ['opt1'] && $limited->ruleRoles(true) === [], 'Read-only ceiling failed');
	}
} finally {
	foreach (new DirectoryIterator($dir) as $entry) {
		if ($entry->isFile()) {
			unlink($entry->getPathname());
		}
	}
	rmdir($dir);
}
echo "Interface-scoped rule authorization, concurrent grant changes and hidden-row preservation passed.\n";
