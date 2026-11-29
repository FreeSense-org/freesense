<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\DynamicDns;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\DynamicDns\CheckIpServices;
use FreeSense\DynamicDns\DynamicDnsClient;
use FreeSense\DynamicDns\DynamicDnsClients;
use FreeSense\DynamicDns\ProviderCatalog;
use FreeSense\DynamicDns\Proxy;
use FreeSense\DynamicDns\Rfc2136Client;
use FreeSense\DynamicDns\Rfc2136Clients;
use FreeSense\DynamicDns\SourceAddresses;
use FreeSense\DynamicDns\StatusView;
use FreeSense\DynamicDns\UpdateState;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;

/*
 * Read operations of the three Dynamic DNS tabs and of the dashboard widget. Saved values are returned for the editors,
 * never a password or TSIG key: only whether one is stored.
 */
final readonly class DynamicDnsPage implements PageReader {
	public function __construct(private ?SourceAddresses $sources = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$status = new StatusView(new UpdateState($store->directory), $this->sources ?? new SourceAddresses(store: $store));
		$data = match (true) {
			str_ends_with($path, Rfc2136Form::PAGE) => self::rfc2136($document, $status),
			str_ends_with($path, CheckIpForm::PAGE) => self::checkIp($document),
			default => self::dynamicDns($document, $status),
		};
		return new ManagementResponse(200, ['data' => $data]);
	}

	public static function dynamicDns(DOMDocument $document, StatusView $status): array {
		$editors = array_map(static function (DynamicDnsClient $client): array {
			$text = static fn(string $name): string => $client->text($name);
			$values = ['disable' => !$client->enabled(), 'type' => $client->type(), 'interface' => $client->interface(),
				'requestif' => $client->requestInterface(), 'check_ip_mode' => $client->checkIpMode()];
			foreach (['host', 'domainname', 'mx', 'username', 'zoneid', 'updateurl', 'resultmatch', 'ttl', 'maxcacheage', 'descr'] as $name) {
				$values[$name] = $text($name);
			}
			foreach (DynamicDnsClients::FLAGS as $flag) $values[$flag] = $client->flag($flag);
			return $values + ['hasPassword' => $client->password() !== ''];
		}, DynamicDnsClients::all($document));
		$providers = [];
		foreach (ProviderCatalog::labels() as $type => $label) {
			$providers[$type] = ProviderCatalog::fields($type);
		}
		return ['revision' => DynamicDnsClients::list()->revision($document), 'rows' => $status->dynamicDns($document),
			'clients' => $editors, 'providers' => $providers, 'proxy' => Proxy::configured($document) !== null];
	}

	private static function rfc2136(DOMDocument $document, StatusView $status): array {
		$editors = array_map(static function (Rfc2136Client $client): array {
			$values = ['enable' => $client->enabled(), 'interface' => $client->interface(), 'recordtype' => $client->recordType(),
				'keyalgorithm' => $client->text('keyalgorithm') ?: 'hmac-md5', 'ttl' => $client->text('ttl') ?: '60'];
			foreach (['host', 'zone', 'keyname', 'server', 'updatesource', 'updatesourcefamily', 'descr'] as $name) {
				$values[$name] = $client->text($name);
			}
			return $values + ['usetcp' => $client->flag('usetcp'), 'usepublicip' => $client->flag('usepublicip'),
				'hasKey' => $client->text('keydata') !== ''];
		}, Rfc2136Clients::all($document));
		return ['revision' => Rfc2136Clients::list()->revision($document), 'rows' => $status->rfc2136($document), 'clients' => $editors];
	}

	/** The pinned page's sample of a Check IP server, shown as text. */
	private const string SAMPLE_PHP = '<html><head><title>Current IP Check</title></head><body>Current IP Address: <?=$_SERVER[\'REMOTE_ADDR\']?></body></html>';

	private static function checkIp(DOMDocument $document): array {
		$services = [];
		foreach (CheckIpServices::saved($document) as $index => $row) {
			$services[] = ['index' => $index, 'enable' => isset($row['enable']), 'name' => $row['name'] ?? '', 'url' => $row['url'] ?? '',
				'username' => $row['username'] ?? '', 'verifysslpeer' => isset($row['verifysslpeer']), 'curl_proxy' => isset($row['curl_proxy']),
				'descr' => $row['descr'] ?? '', 'hasPassword' => ($row['password'] ?? '') !== ''];
		}
		return ['revision' => CheckIpServices::list()->revision($document), 'services' => $services,
			'factory' => CheckIpServices::FACTORY + ['enable' => CheckIpServices::factoryEnabled($document)],
			'proxy' => Proxy::configured($document) !== null, 'samplePhp' => self::SAMPLE_PHP];
	}
}
