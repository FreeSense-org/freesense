<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Management\WebUiResolution;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Interfaces\LanAddress;
use InvalidArgumentException;

/** Live statistics on the enabled WebUI listener, for the same credentials and grant as its interface pages. */
final readonly class WebUiLiveEndpoint implements LiveEndpoint {
	private function __construct(private WebUiResolution $web) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$web = WebUiSettings::resolve($doc);
		return $web->active() ? new self($web) : null;
	}

	public function liveListener(): array {
		return [(string)$this->web->address, $this->web->port];
	}

	public function allowsClient(string $peer): bool {
		return filter_var($peer, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && $peer !== $this->web->address
			&& LanAddress::isHostOnNetwork($peer, (string)$this->web->client);
	}

	public function liveApproval(): string {
		return hash('sha256', 'webui ' . json_encode($this->web->permit(), JSON_THROW_ON_ERROR));
	}

	public function liveAllows(DOMDocument $doc, string $binding, int $now): bool {
		try {
			return (new DOMXPath($doc))->evaluate('boolean(/freesense/restapi/enable)')
				&& ApiIdentity::resume($doc, $binding, $now)?->allows(ApiPermission::Interfaces) === true;
		} catch (InvalidArgumentException) {
			return false;
		}
	}
}
