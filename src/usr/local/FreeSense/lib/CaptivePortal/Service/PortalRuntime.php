<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Service;

use Closure;
use DOMDocument;
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\RadiusAccounting;
use FreeSense\Auth\Servers\RadiusClient;
use FreeSense\Auth\Servers\RadiusTransport;
use FreeSense\Auth\Servers\UdpRadiusTransport;
use FreeSense\CaptivePortal\Portal\PortalController;
use FreeSense\CaptivePortal\Runtime\Accounting;
use FreeSense\CaptivePortal\Runtime\PacketFilter;
use FreeSense\CaptivePortal\Runtime\PipeRegistry;
use FreeSense\CaptivePortal\Runtime\PortalAuthenticator;
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\Runtime\PortalLog;
use FreeSense\CaptivePortal\Runtime\Pruner;
use FreeSense\CaptivePortal\Runtime\SessionManager;
use FreeSense\CaptivePortal\Runtime\StaticEntries;
use FreeSense\CaptivePortal\Voucher\VoucherAuthority;
use FreeSense\CaptivePortal\Voucher\VoucherLedger;
use FreeSense\Config\ConfigurationStore;

/** The wired runtime objects of one process. Tests supply fake native commands, transport, resolver and clock. */
final readonly class PortalRuntime {
	public PipeRegistry $pipes;
	public PortalAuthenticator $authenticator;
	public Accounting $accounting;
	public StaticEntries $entries;
	public SessionManager $sessions;
	public VoucherLedger $ledger;
	public VoucherAuthority $vouchers;
	public Pruner $pruner;
	public PortalController $controller;
	public Closure $now;

	/** @param Closure(Closure(DOMDocument):void):void $edit */
	public function __construct(public PortalDatabase $db, public PacketFilter $filter, Closure $edit, public PortalLog $log = new PortalLog(),
		RadiusTransport $radius = new UdpRadiusTransport(), ?Closure $resolve = null, ?Closure $now = null) {
		$this->now = $now ?? time(...);
		$servers = new AuthServers(new ConfiguredCaRefids());
		$this->pipes = new PipeRegistry($db);
		$this->authenticator = new PortalAuthenticator(new BcryptHasher(), new RadiusClient($radius), ExternalAuthenticator::standard(), $servers, $this->now);
		$this->accounting = new Accounting(new RadiusAccounting($radius), $servers, $log);
		$this->entries = new StaticEntries($db, $filter, $this->pipes, $resolve ?? StaticEntries::resolver());
		$this->sessions = new SessionManager($db, $filter, $this->pipes, $this->accounting, $this->entries, $log, $edit, $this->now);
		$this->ledger = new VoucherLedger($db);
		$this->vouchers = new VoucherAuthority($this->ledger);
		$this->pruner = new Pruner($this->sessions, $this->authenticator, $this->accounting, $db, $log, $this->now);
		$this->controller = new PortalController($this->sessions, $this->authenticator, $this->vouchers, $db, $log, $this->now);
	}

	public static function forStore(ConfigurationStore $store): self {
		return new self(PortalDatabase::standard(), new PacketFilter(), static function (Closure $change) use ($store): void {
			$store->editDocument(static function (DOMDocument $doc) use ($change): void {
				$change($doc);
			});
		});
	}
}
