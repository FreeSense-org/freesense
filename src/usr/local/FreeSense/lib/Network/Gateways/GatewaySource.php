<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\Routing\NativeStaticRoutes;
use Closure;
use DomainException;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;

/** Read the exact native source and scoped destination for an approved probe or gateway selection. */
final readonly class GatewaySource {
	public function __construct(private Closure $command = CommandOutput::read(...), private NetworkFacts $facts = new SystemInfo()) {}

	public static function destination(array $link): string {
		return str_starts_with($link['gateway'],'fe80:') ? $link['gateway'].'%'.$link['device'] : $link['gateway'];
	}

	public static function acceptsSource(array $link,string $source): bool {
		if (!str_starts_with($link['gateway'],'fe80:')) return $source === $link['primary'];
		[$address,$zone] = array_pad(explode('%',$source,2),2,null);
		$host = IpLiteral::parse($address);
		return $zone === $link['device'] && $host?->isIpv6Gateway() && !$host->isRoutedIpv6() && $host->selector() === $address;
	}

	public function resolve(array $link, bool $systemDefault, array $devices): array {
		(new NativeStaticRoutes($this->command, facts: $this->facts))->requireGateways([$link],$devices);
		$gateway = $link['gateway'];
		$device = $link['device'];
		if ($systemDefault && (new IpDefaultRoute($this->command,IpLiteral::parse($gateway)->version(),$this->facts))->current(0)
			!== ['gateway'=>$gateway,'device'=>$device]) throw new DomainException('The verified system default differs from this gateway.');
		$source = $link['primary'];
		if (str_starts_with($gateway,'fe80:')) {
			$source = InterfaceBinding::linkLocalSource($devices,$device).'%'.$device;
		}
		return ['key'=>GatewayMonitor::identity($link),'source'=>$source,'destination'=>self::destination($link)];
	}
}
