<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Diagnostics\SnapshotCollector;

/* Read operation of Interfaces > Assignments: the table of assigned interfaces and the ports a new interface can use. */
final readonly class InterfaceAssignmentsPage implements PageReader {
	// The router builds page readers without arguments, so the default prefix is the installation this file belongs to
	// (<prefix>/FreeSense/lib/Http), not a fixed /usr/local: a relocated tree then sees its own installed packages.
	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(), private string $prefix = __DIR__ . '/../../../..') {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		if ($path !== InterfaceAssignmentForm::PATH) {
			return ManagementResponse::error(404, 'not_found', 'No such resource.');
		}
		$view = (new InterfaceAssignments())->view($document, $this->collector->collect()->devices, isset(PackageRegistration::installed($this->prefix)['wireguard']));
		return new ManagementResponse(200, ['data' => $view]);
	}
}
