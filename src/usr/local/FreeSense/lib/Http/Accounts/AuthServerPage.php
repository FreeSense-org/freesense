<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\NativeLdapTransport;
use FreeSense\Config\ConfigurationStore;

/**
 * Read operation of System > User Manager > Authentication Servers: the configured servers (secrets only as "is set"), whether
 * each can be removed, and the choices of the editor. The Local Database is not listed here; it is built in.
 */
final readonly class AuthServerPage implements PageReader {
	public function __construct(private ?AuthServers $servers = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== AuthServerForm::PATH) return ManagementResponse::error(404, 'not_found', 'No such resource.');
		$servers = $this->servers ?? new AuthServers(new ConfiguredCaRefids());
		$rows = [];
		foreach ($servers->all($document) as $server) {
			$used = $servers->usedBy($document, $server->name());
			$rows[] = ['id' => $server->refid(), 'name' => $server->name(), 'type' => $server->type(), 'host' => $server->host(),
				'values' => $server->masked(), 'usedBy' => $used, 'canDelete' => $used === []];
		}
		return new ManagementResponse(200, ['data' => [
			'revision' => $servers->revision($document), 'servers' => $rows,
			'options' => ['urlTypes' => AuthServers::URL_TYPES, 'caChoices' => $servers->caChoices($document), 'templates' => AuthServers::TEMPLATES,
				'nasChoices' => self::nasChoices($document), 'ldapAvailable' => NativeLdapTransport::available()]]]);
	}

	/** Interfaces with a static IPv4 address, by interface key, for the NAS-IP-Address choice. @return array<string,string> */
	private static function nasChoices(DOMDocument $document): array {
		$choices = [];
		foreach ((new DOMXPath($document))->query('/freesense/interfaces/*[ipaddr]') as $interface) {
			$ip = trim($interface->getElementsByTagName('ipaddr')->item(0)?->textContent ?? '');
			if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || preg_match('/\A[a-z0-9_]{1,32}\z/', $interface->nodeName) !== 1) continue;
			$description = trim($interface->getElementsByTagName('descr')->item(0)?->textContent ?? '');
			$choices[$interface->nodeName] = ($description !== '' ? $description : strtoupper($interface->nodeName)) . ' - ' . $ip;
		}
		return $choices;
	}
}
