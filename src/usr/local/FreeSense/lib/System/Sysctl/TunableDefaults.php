<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

/**
 * The kernel settings FreeSense sets at every boot, with the value and a short explanation each. One place, per architecture.
 * Values keep their 1.2 meaning. Settings that belong to another capability are not listed: the console bell (notifications),
 * Speed Shift and CPPC (performance), pf request limits (firewall), IPsec filter mode, ZFS timeouts and the retired
 * syscons and mbuf workarounds. A setting the running kernel does not have is skipped when defaults are applied.
 */
final readonly class TunableDefaults {
	private const array COMMON = [
		'net.inet.ip.portrange.first' => ['1024', 'First port the system hands out for outgoing connections.'],
		'net.inet.tcp.blackhole' => ['2', 'Silently drop TCP segments sent to closed ports instead of answering with a reset.'],
		'net.inet.udp.blackhole' => ['1', 'Silently drop UDP datagrams sent to closed ports instead of answering with an ICMP error.'],
		'net.inet.ip.random_id' => ['1', 'Use random IP identification numbers.'],
		'net.inet.tcp.drop_synfin' => ['1', 'Drop TCP segments that have both SYN and FIN set.'],
		'net.inet.ip.redirect' => ['1', 'Send IPv4 ICMP redirects when a packet could take a shorter path.'],
		'net.inet6.ip6.redirect' => ['1', 'Send IPv6 ICMP redirects when a packet could take a shorter path.'],
		'net.inet6.ip6.use_tempaddr' => ['0', 'Create IPv6 privacy (temporary) addresses.'],
		'net.inet6.ip6.prefer_tempaddr' => ['0', 'Prefer IPv6 temporary addresses for outgoing connections.'],
		'net.inet.tcp.syncookies' => ['1', 'Answer TCP connection floods with SYN cookies.'],
		'net.inet.tcp.recvspace' => ['65228', 'Default TCP receive buffer size in bytes.'],
		'net.inet.tcp.sendspace' => ['65228', 'Default TCP send buffer size in bytes.'],
		'net.inet.tcp.delayed_ack' => ['0', 'Delay TCP acknowledgements to combine them.'],
		'net.inet.udp.maxdgram' => ['57344', 'Largest UDP datagram that can be sent, in bytes.'],
		'net.link.bridge.member_ifaddrs' => ['1', 'Allow bridge member interfaces to carry their own addresses.'],
		'net.link.bridge.pfil_onlyip' => ['0', 'Filter only IP packets on bridges.'],
		'net.link.bridge.pfil_member' => ['1', 'Filter packets on the bridge member interfaces.'],
		'net.link.bridge.pfil_bridge' => ['0', 'Filter packets on the bridge interface itself.'],
		'net.link.tap.user_open' => ['1', 'Let unprivileged users open tap devices.'],
		'net.link.vlan.mtag_pcp' => ['1', 'Carry the VLAN priority in the packet tag.'],
		'kern.randompid' => ['347', 'Randomise process identifiers.'],
		'net.inet.ip.intr_queue_maxlen' => ['1000', 'Length of the IPv4 input queue.'],
		'net.inet.tcp.log_debug' => ['0', 'Log TCP debugging messages.'],
		'net.inet.tcp.tso' => ['1', 'Use TCP segmentation offload.'],
		'net.inet.icmp.icmplim' => ['0', 'Limit of ICMP error replies per second (0 means no limit).'],
		'vfs.read_max' => ['32', 'Number of blocks read ahead during sequential file reads.'],
		'kern.ipc.maxsockbuf' => ['4262144', 'Largest socket buffer in bytes.'],
		'net.inet.ip.process_options' => ['0', 'Process IP options (0 ignores them).'],
		'kern.random.harvest.mask' => ['351', 'Sources the random number generator collects entropy from.'],
		'net.route.netisr_maxqlen' => ['1024', 'Length of the routing socket input queue.'],
		'net.inet.udp.checksum' => ['1', 'Compute and verify UDP checksums.'],
		'net.inet.icmp.reply_from_interface' => ['1', 'Answer ICMP from the address of the receiving interface.'],
		'net.inet6.ip6.rfc6204w3' => ['1', 'Accept router advertisements without the Managed flag as RFC 6204 section W-3 requires.'],
		'net.key.preferred_oldsa' => ['0', 'Prefer the oldest IPsec security association.'],
		'net.inet.carp.senderr_demotion_factor' => ['0', 'CARP demotion added when sending an advertisement fails.'],
		'net.pfsync.carp_demotion_factor' => ['0', 'CARP demotion added while pfsync is not in sync.'],
		'net.raw.recvspace' => ['65536', 'Default receive buffer of raw sockets in bytes.'],
		'net.raw.sendspace' => ['65536', 'Default send buffer of raw sockets in bytes.'],
		'net.inet.raw.recvspace' => ['131072', 'Default receive buffer of raw IPv4 sockets in bytes.'],
		'net.inet.raw.maxdgram' => ['131072', 'Largest raw IPv4 datagram in bytes.'],
		'kern.corefile' => ['/root/%N.core', 'Where program crash dumps are written.'],
	];
	private const array ARM = [
		'kern.shutdown.secure_halt' => ['1', 'Require the secure halt procedure on ARM boards.'],
	];

	public function __construct(private bool $arm = false) {}

	public static function forThisMachine(): self {
		return new self(str_starts_with(php_uname('m'), 'arm') || str_starts_with(php_uname('m'), 'aarch64'));
	}

	/** @return array<string,array{0:string,1:string}> name to [value, explanation] in natural name order */
	public function all(): array {
		$all = self::COMMON + ($this->arm ? self::ARM : []);
		uksort($all, strnatcmp(...));
		return $all;
	}

	public function value(string $name): ?string {
		return $this->all()[$name][0] ?? null;
	}
}
