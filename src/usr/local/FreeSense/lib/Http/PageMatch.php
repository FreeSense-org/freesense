<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Auth\ApiPermission;

/* A request path resolved to its page and the surface it addresses. */
final readonly class PageMatch {
	public function __construct(public PageDefinition $page, public PageTarget $target) {}

	/** Data reads need the read grant, editor reads the editor grant. The shell and the module carry no data. */
	public function permission(): ?ApiPermission {
		return match ($this->target) {
			PageTarget::Data => $this->page->readGrant,
			PageTarget::Editor => $this->page->editorGrant ?? $this->page->readGrant,
			PageTarget::Shell, PageTarget::Asset => null,
		};
	}

	public function route(): ManagementRoute {
		return match ($this->target) {
			PageTarget::Shell => ManagementRoute::Shell,
			PageTarget::Data, PageTarget::Editor => ManagementRoute::CatalogData,
			PageTarget::Asset => ManagementRoute::CatalogAsset,
		};
	}
}
