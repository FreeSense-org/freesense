<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

/*
 * One feature's share of the management router. A feature registers its own paths, public files, grants and commands here
 * and is listed in ManagementRoute::FEATURES; the route names themselves are the cases of ManagementRoute.
 */
interface FeatureRoutes {
	/** @return array<string,ManagementRoute> */
	public function paths(): array;

	/** @return array<string,ManagementRoute> */
	public function patterns(): array;

	/** @return list<array{ManagementRoute,string,string}> */
	public function assets(): array;

	/** @return list<list<mixed>> */
	public function grants(): array;

	/** @return array<string,SystemCommand> */
	public function commands(): array;
}
