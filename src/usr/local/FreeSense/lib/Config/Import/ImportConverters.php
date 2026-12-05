<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

/** The ordered section converters. The order is the dependency order (see SectionConverter). */
final class ImportConverters {
	/** @return list<SectionConverter> */
	public static function all(): array {
		return [new VirtualIpConverter(), new DeviceConverter(), new WirelessConverter(), new InterfaceConverter(), new RoutingConverter(), new ResolverConverter(), new DhcpConverter(), new AliasConverter(), new ScheduleConverter(), new ShaperConverter(), new FirewallConverter(), new NatConverter(), new PackageRepositoryConverter(), new NetworkServicesConverter(), new NameAndWakeConverter(), new CaptivePortalConverter(), new RemoteBackupConverter()];
	}
}
