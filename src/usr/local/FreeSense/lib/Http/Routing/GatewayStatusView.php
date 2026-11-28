<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Routing;

use FreeSense\Http\Diagnostics\DiagnosticSnapshot;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ScalarInput;
use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Gateways\GatewayQualityHistory;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final class GatewayStatusView {
	public const string PAGE = '/status/gateways';
	public const string PATH = '/api/v1/status/gateways';
	public const string HISTORY = self::PATH . '/history';
	public const string GROUP_PAGE = self::PAGE . '/groups';
	public const string GROUP_PATH = self::PATH . '/groups';
	private const array STATES = ['online','degraded','down','pending','disabled','unavailable'];
	private const array FIELDS = [
		'state'=>['type'=>'enum','choices'=>['all',...self::STATES],'required'=>false],
		'filter'=>['type'=>'string','format'=>'stateSearch','maxBytes'=>100,'required'=>false],
	];

	public static function descriptor(): array {
		$fields=self::FIELDS;
		$fields['state']['default']='all';
		return ['path'=>self::PATH,'encoding'=>'json','fields'=>$fields,'interfaces'=>(object)[]];
	}

	public static function groups(ConfigurationStore $store,array $server,?Closure $read): ManagementResponse {
		try {
			return $store->withLockedDocument(static function(DOMDocument $doc) use ($store,$server,$read): ManagementResponse {
				if (!(new \DOMXPath($doc))->evaluate('boolean(/freesense/restapi/enable)')) return ManagementResponse::error(404,'not_enabled','Management API access is disabled.');
				$now = time();
				$identity = ApiIdentity::authenticate($doc,$server['HTTP_AUTHORIZATION'] ?? '',$now);
				if ($identity === null) return ManagementResponse::error(401,'unauthorized','A valid API key is required.');
				if (!$identity->mayUseApi() || !$identity->allows(ApiPermission::GatewayGroupStatus)) {
					return ManagementResponse::error(403,'forbidden','The credential cannot access this resource.');
				}
				try {
					[, $raw] = ManagementRoute::splitUri($server['REQUEST_URI']);
					ManagementRoute::decodeQuery($raw,[]);
				} catch (FormError $error) {
					return $error->response();
				} catch (InvalidArgumentException) {
					return ManagementResponse::error(400,'invalid_query','This status page does not accept query fields.');
				}
				$data = $read === null ? (new GatewayGroupActivation($store))->operationalStatus($doc,$now) : $read($doc,$now);
				return new ManagementResponse(200,['data'=>$data]);
			});
		} catch (\RuntimeException|\JsonException|InvalidArgumentException) {
			return ManagementResponse::error(503,'gateway_groups_unavailable','Approved gateway group status is unavailable.');
		}
	}

	public static function historyDescriptor(): array {
		return ['path'=>self::HISTORY,'encoding'=>'json','fields'=>['range'=>['type'=>'enum','choices'=>array_keys(GatewayQualityHistory::RANGES),
			'default'=>'1h','required'=>false]]];
	}

	public static function history(ConfigurationStore $store, DOMDocument $doc, string $uri, ?Closure $read): ManagementResponse {
		$fields = self::historyDescriptor()['fields'];
		$validate = static function(array $query) use ($fields): string {
			try { return ScalarInput::normalize($query['range'] ?? '1h',$fields['range'],true); }
			catch (InvalidArgumentException $error) { throw new InvalidField('range',$error->getMessage()); }
		};
		$reader = $read ?? static function(string $range) use ($store,$doc): array {
			$now = time();
			$inputs = (new GatewayMonitor($store))->historyInputs($doc,$now);
			return (new GatewayQualityHistory())->read($range,$now,$inputs);
		};
		return DiagnosticSnapshot::read($uri,$fields,$validate,$reader,'gateway_history_unavailable','Gateway history is unavailable.');
	}

	private static function filters(array $query): array {
		$values=['state'=>'all','filter'=>''];
		foreach ($query as $name=>$value) {
			try {
				$values[$name]=ScalarInput::normalize($value,self::FIELDS[$name],true);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($name,$error->getMessage());
			}
		}
		return $values;
	}

	public static function snapshot(ConfigurationStore $store,DOMDocument $doc,string $uri,?Closure $read): ManagementResponse {
		$reader=static function(array $filters) use ($store,$doc,$read): array {
			$snapshot=$read===null ? (new GatewayMonitor($store))->status($doc) : $read($doc);
			$counts=array_fill_keys(self::STATES,0);
			$rows=[];
			foreach ($snapshot['gateways'] as $row) {
				++$counts[$row['state']];
				if ($filters['state']!=='all' && $filters['state']!==$row['state']) continue;
				$search=implode(' ',[$row['name'],$row['role'],$row['device']??'',$row['gateway'],$row['monitor'],$row['description'],$row['reason']]);
				if ($filters['filter']!=='' && stripos($search,$filters['filter'])===false) continue;
				$rows[]=$row;
			}
			return ['gateways'=>$rows,'counts'=>$counts,'total'=>array_sum($counts),'sampled_at'=>$snapshot['sampled_at']];
		};
		return DiagnosticSnapshot::read($uri,self::FIELDS,self::filters(...),$reader,'gateway_status_unavailable','Gateway monitoring status is unavailable. Refresh to try again.');
	}
}
