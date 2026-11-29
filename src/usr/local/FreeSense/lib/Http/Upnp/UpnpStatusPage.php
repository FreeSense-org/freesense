<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Upnp;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Upnp\UpnpService;
use FreeSense\System\Upnp\UpnpSettings;
use InvalidArgumentException;
use RuntimeException;

/* Read operation of Status > UPnP IGD & PCP: the live port maps in the daemon's firewall anchor. */
final readonly class UpnpStatusPage implements PageReader {
	public function __construct(private ?UpnpService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$service = $this->service ?? new UpnpService();
		$enabled = UpnpSettings::fromDocument($document)->enabled;
		$maps = [];
		$error = '';
		if ($enabled) {
			try {
				$maps = $service->mappings();
			} catch (RuntimeException) {
				$error = 'The port maps could not be read from the firewall.';
			}
		}
		$names = [];
		try {
			foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) $names[$binding->device] = $binding->field('descr') ?: strtoupper($role);
		} catch (InvalidArgumentException) {
			// Without bindings the device names are shown.
		}
		foreach ($maps as &$map) $map['interface'] = $names[$map['interface']] ?? $map['interface'];
		return new ManagementResponse(200, ['data' => ['enabled' => $enabled, 'running' => $enabled && $service->running(), 'maps' => $maps,
			'error' => $error]]);
	}
}
