<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;

/*
 * What turns a live FreeSense system into installer media: the physical consoles run the guided installer (as the installed
 * system runs its console menu) and the loader gives the video console the FreeSense orange. Content only; the media build writes it.
 */
final class InstallerMedia {
	/**
	 * The installer draws a full-screen menu on the consoles. FreeBSD's syslog.conf also writes errors to /dev/console, which
	 * scrolls the screen (a 25-row BIOS console loses the top of the menu); here every message goes to the log files only,
	 * which the installer log and the Rescue Shell read.
	 */
	public const string SYSLOG = "*.notice;authpriv.none;kern.debug;lpr.info;mail.crit;news.err\t/var/log/messages\n"
		. "security.*\t/var/log/security\nauth.info;authpriv.info\t/var/log/auth.log\n*.err\t/var/log/messages\n";

	public const string COMMAND = '/usr/local/sbin/freesense-install menu --repository file:///media/repo';

	/** The first video and serial consoles start the installer. The second video terminal keeps a login for a person at the machine. */
	public static function ttys(string $current): string {
		$out = [];
		foreach (explode("\n", rtrim($current, "\n")) as $line) {
			$fields = preg_split('/\s+/', trim($line));
			$tty = $fields[0] ?? '';
			if ($tty === 'ttyv0' || $tty === 'ttyu0') {
				$line = "$tty\t\"" . self::COMMAND . "\"\tvt100\t" . ($tty === 'ttyu0' ? 'onifexists' : 'on') . ' secure';
			} elseif ($tty === 'console') {
				$line = "console\tnone\tunknown\toff secure";
			} elseif (preg_match('/\Atty[uv][0-9a-f]+\z/D', $tty) === 1 && $tty !== 'ttyv1') {
				$line = "$tty\tnone\tunknown\toff";
			}
			$out[] = $line;
		}
		return implode("\n", $out) . "\n";
	}

	/**
	 * loader.conf entries for the medium. A hybrid medium boots both ways and names no console: the loader refuses the whole
	 * list when one name does not exist under the firmware it runs on.
	 * @return array<string, string>
	 */
	public static function loader(string $firmware): array {
		if ($firmware !== 'hybrid' && !in_array($firmware, StorageRequest::FIRMWARE, true)) {
			throw new InvalidArgumentException('Unknown firmware.');
		}
		return ['autoboot_delay' => '3', 'loader_logo' => 'none', 'boot_mute' => 'YES', 'boot_multicons' => 'YES', 'boot_serial' => 'YES']
			+ ($firmware === 'hybrid' ? [] : ['console' => ($firmware === 'uefi' ? 'efi' : 'vidconsole') . ',comconsole'])
			+ ['comconsole_speed' => '115200', 'kern.vt.color.3.rgb' => '255,138,0'];
	}

	/**
	 * The files that make a root with the installed packages the live system of the hybrid ISO: read-only root on the
	 * medium, memory file systems for what is written, no appliance services, and the installer on the consoles.
	 * @return array<string, string> path => content
	 */
	public static function files(string $label, string $ttys): array {
		if (preg_match('/\A[A-Z0-9_]{1,32}\z/D', $label) !== 1) {
			throw new InvalidArgumentException('Invalid volume label.');
		}
		$loader = ['vfs.root.mountfrom' => "cd9660:/dev/iso9660/$label"] + self::loader('hybrid');
		$rc = ['hostname' => 'freesense-installer', 'root_rw_mount' => 'NO', 'populate_var' => 'YES', 'dumpdev' => 'NO', 'syslogd_flags' => '-ss',
			'sendmail_enable' => 'NONE', 'cron_enable' => 'NO', 'sshd_enable' => 'NO', 'ntpd_enable' => 'NO', 'nuageinit_enable' => 'NO',
			'firstboot_pkg_upgrade_enable' => 'NO', 'freesense_config_enable' => 'NO', 'freesense_routing_enable' => 'NO',
			'freesense_management_enable' => 'NO', 'freesense_be_health_enable' => 'NO', 'freesense_zfs_be_mounts_enable' => 'NO',
			'freesense_dhcp4_enable' => 'NO', 'freesense_dhcp6_client_enable' => 'NO', 'freesense_dhcrelay_enable' => 'NO',
			'freesense_filterlog_enable' => 'NO', 'freesense_ifgroups_enable' => 'NO', 'freesense_ipsec_enable' => 'NO',
			'freesense_ipv6_enable' => 'NO', 'freesense_kea6_enable' => 'NO', 'freesense_ntpd_enable' => 'NO', 'freesense_igmpproxy_enable' => 'NO',
			'freesense_snmp_enable' => 'NO', 'freesense_upnp_enable' => 'NO', 'freesense_captiveportal_enable' => 'NO',
			'freesense_openvpn_enable' => 'NO', 'freesense_ra_enable' => 'NO', 'freesense_resolver_enable' => 'NO',
			'freesense_dns_forwarder_enable' => 'NO', 'freesense_fleet_prepare_enable' => 'NO',
			'freesense_sshguard_enable' => 'NO', 'freesense_bootup_notice_enable' => 'NO', 'freesense_logs_enable' => 'NO',
			'freesense_ramdisk_enable' => 'NO', 'pf_enable' => 'NO', 'scponlyc_enable' => 'NO'];
		$assign = static fn(array $values): string => implode('', array_map(static fn(string $k, string $v): string => "$k=\"$v\"
",
			array_keys($values), $values));
		$fstab = "/dev/iso9660/$label	/	cd9660	ro	0	0
";
		foreach (['/tmp' => 'rw,mode=1777', '/var' => 'rw', '/cf' => 'rw,mode=700'] as $mount => $options) {
			$fstab .= "tmpfs	$mount	tmpfs	$options	0	0
";
		}
		return ['/etc/fstab' => $fstab, '/boot/loader.conf' => $assign($loader), '/etc/rc.conf' => $assign($rc), '/etc/ttys' => self::ttys($ttys),
			'/etc/syslog.conf' => self::SYSLOG];
	}
}
