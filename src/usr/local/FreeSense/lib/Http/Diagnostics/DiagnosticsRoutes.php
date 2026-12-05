<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Auth\ApiPermission;
use FreeSense\Http\FeatureRoutes;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\SystemCommand;

/* Routes, public files, grants and commands of the Diagnostics pages. */
final readonly class DiagnosticsRoutes implements FeatureRoutes {
	/** Exact public paths. */
	public function paths(): array {
		return [
			PingForm::PAGE => ManagementRoute::Shell,
			PingForm::PATH => ManagementRoute::Ping,
			TracerouteForm::PAGE => ManagementRoute::Shell,
			DnsLookupForm::PAGE => ManagementRoute::Shell,
			SystemActivityView::PAGE => ManagementRoute::Shell,
			SmartView::PAGE => ManagementRoute::Shell,
			TablesView::PAGE => ManagementRoute::Shell,
			SystemActivityView::PATH => ManagementRoute::SystemActivity,
			SmartView::PATH => ManagementRoute::Smart,
			TablesView::PATH => ManagementRoute::Tables,
			TracerouteForm::PATH => ManagementRoute::Traceroute,
			NeighborView::ARP_PAGE => ManagementRoute::Shell,
			NeighborView::NDP_PAGE => ManagementRoute::Shell,
			SocketView::PAGE => ManagementRoute::Shell,
			NeighborView::ARP_PATH => ManagementRoute::ArpTable,
			NeighborView::NDP_PATH => ManagementRoute::NdpTable,
			SocketView::PATH => ManagementRoute::SocketTable,
			TestPortForm::PAGE => ManagementRoute::Shell,
			ResetStatesForm::PAGE => ManagementRoute::Shell,
			TestPortForm::PATH => ManagementRoute::TestPort,
			ResetStatesForm::PATH => ManagementRoute::ResetStates,
			'/assets/diagnostics/test-port.js' => ManagementRoute::TestPortScript,
			'/assets/diagnostics/reset-states.js' => ManagementRoute::ResetStatesScript,
			StateTableView::PAGE => ManagementRoute::Shell,
			RouteTableView::PAGE => ManagementRoute::Shell,
			'/assets/diagnostics/routes.js' => ManagementRoute::RoutesScript,
			'/assets/diagnostics/system.js' => ManagementRoute::SystemDiagnosticsScript,
			'/assets/diagnostics/system.css' => ManagementRoute::SystemDiagnosticsStyles,
			'/assets/diagnostics/neighbors.js' => ManagementRoute::NeighborsScript,
			'/assets/diagnostics/sockets.js' => ManagementRoute::SocketsScript,
			'/assets/diagnostics/dns-lookup.js' => ManagementRoute::DnsLookupScript,
			'/assets/diagnostics/states.js' => ManagementRoute::StatesScript,
			RouteTableView::PATH => ManagementRoute::Routes,
			StateTableView::PATH => ManagementRoute::States,
			PfDiagnosticsView::INFO_PAGE => ManagementRoute::Shell,
			PfDiagnosticsView::TOP_PAGE => ManagementRoute::Shell,
			PfDiagnosticsView::SUMMARY_PAGE => ManagementRoute::Shell,
			PfDiagnosticsView::SOURCES_PAGE => ManagementRoute::Shell,
			PfDiagnosticsView::INFO_PATH => ManagementRoute::PfInfo,
			PfDiagnosticsView::TOP_PATH => ManagementRoute::PfTop,
			PfDiagnosticsView::SUMMARY_PATH => ManagementRoute::StatesSummary,
			PfDiagnosticsView::SOURCES_PATH => ManagementRoute::SourceTracking,
			PfDiagnosticsView::SCRIPT => ManagementRoute::PfScript,
		];
	}

	/** Anchored patterns, tried when no exact path matches. */
	public function patterns(): array {
		return [];
	}

	/** Public files: route, installed path and media type. */
	public function assets(): array {
		return [
			[ManagementRoute::RoutesScript, 'www/assets/diagnostics/routes.js','text/javascript'],
			[ManagementRoute::SystemDiagnosticsScript, 'www/assets/diagnostics/system.js', 'text/javascript'],
			[ManagementRoute::SystemDiagnosticsStyles, 'www/assets/diagnostics/system.css', 'text/css'],
			[ManagementRoute::NeighborsScript, 'www/assets/diagnostics/neighbors.js', 'text/javascript'],
			[ManagementRoute::SocketsScript, 'www/assets/diagnostics/sockets.js', 'text/javascript'],
			[ManagementRoute::DnsLookupScript, 'www/assets/diagnostics/dns-lookup.js','text/javascript'],
			[ManagementRoute::TestPortScript, 'www/assets/diagnostics/test-port.js','text/javascript'],
			[ManagementRoute::ResetStatesScript, 'www/assets/diagnostics/reset-states.js','text/javascript'],
			[ManagementRoute::StatesScript, 'www/assets/diagnostics/states.js', 'text/javascript'],
			[ManagementRoute::PfScript, 'www/assets/diagnostics/pf.js', 'text/javascript'],
		];
	}

	/** The grant of each route of this feature, `null` for none: [grant, route, route...]. */
	public function grants(): array {
		return [
			[ApiPermission::DiagnosticRoutes, ManagementRoute::Routes],
			[ApiPermission::SystemActivity, ManagementRoute::SystemActivity],
			[ApiPermission::Smart, ManagementRoute::Smart],
			[ApiPermission::Tables, ManagementRoute::Tables],
			[null, ManagementRoute::SystemDiagnosticsScript, ManagementRoute::SystemDiagnosticsStyles, ManagementRoute::NeighborsScript,
				ManagementRoute::SocketsScript, ManagementRoute::TestPortScript, ManagementRoute::ResetStatesScript, ManagementRoute::PfScript,
				ManagementRoute::StatesScript, ManagementRoute::RoutesScript, ManagementRoute::DnsLookupScript],
			[ApiPermission::ArpTable, ManagementRoute::ArpTable],
			[ApiPermission::NdpTable, ManagementRoute::NdpTable],
			[ApiPermission::SocketTable, ManagementRoute::SocketTable],
			[ApiPermission::RunPing, ManagementRoute::Ping],
			[ApiPermission::RunTraceroute, ManagementRoute::Traceroute],
			[ApiPermission::RunTestPort, ManagementRoute::TestPort],
			[ApiPermission::ResetStates, ManagementRoute::ResetStates],
			[ApiPermission::DiagnosticStates, ManagementRoute::States],
			[ApiPermission::PfInfo, ManagementRoute::PfInfo],
			[ApiPermission::PfTop, ManagementRoute::PfTop],
			[ApiPermission::StatesSummary, ManagementRoute::StatesSummary],
			[ApiPermission::SourceTracking, ManagementRoute::SourceTracking],
		];
	}

	/** @return array<string,SystemCommand> */
	public function commands(): array {
		$commands = [
			TestPortForm::OPERATION => new TestPortForm(),
			ResetStatesForm::OPERATION => new ResetStatesForm(),
			KillStatesForm::OPERATION => new KillStatesForm(),
			PingForm::OPERATION => new PingForm(),
			TracerouteForm::OPERATION => new TracerouteForm(),
			DnsLookupForm::OPERATION => new DnsLookupForm(),
			SourceTrackingForm::OPERATION => new SourceTrackingForm(),
			SmartTestForm::START => new SmartTestForm(),
			SmartTestForm::ABORT => new SmartTestForm(true),
			TableChangeForm::REMOVE => new TableChangeForm(),
			TableChangeForm::EMPTY => new TableChangeForm(true),
			TableRefreshForm::OPERATION => new TableRefreshForm(),
		];
		foreach ([...PacketCaptureForm::cases(), ...PowerForm::cases(), ...FactoryDefaultsForm::cases()] as $form) {
			$commands[$form->value] = $form;
		}
		$commands += NeighborCommand::all();
		return $commands;
	}
}
