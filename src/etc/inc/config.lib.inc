<?php
/*
 * config.lib.inc
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2004-2013 BSD Perimeter
 * Copyright (c) 2013-2016 Electric Sheep Fencing
 * Copyright (c) 2014-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2025-2026 The FreeSense Project
 * Copyright (c) 2009 Erik Kristensen
 * All rights reserved.
 *
 * originally part of m0n0wall (http://m0n0.ch/wall)
 * Copyright (c) 2003-2004 Manuel Kasper <mk@neon1.net>.
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

require_once('globals.inc');
require_once('util.inc');
require_once('xmlparse.inc');

/****f* config/encrypted_configxml
 * NAME
 *   encrypted_configxml - Checks to see if config.xml is encrypted and if so, prompts to unlock.
 * INPUTS
 *   None
 * RESULT
 *   Rewrites config.xml without encryption
 ******/
function encrypted_configxml(?string $file_name = null) {
	// we can only prompt for password if the PHP script is running in a cli
	if (!is_cli_sapi()) {
		return false;
	}

	if (!isset($file_name)) {
		$file_name = g_get('conf_path') . "/config.xml";
	}

	if (!file_exists($file_name)) {
		return false;
	}

	$configtxt = file_get_contents($file_name);
	if (tagfile_deformat($configtxt, $configtxt, "config.xml")) {
		$fp = fopen('php://stdin', 'r');
		$data = "";
		echo "\n\n*** Encrypted config.xml detected ***\n";
		while ($data == "") {
			echo "\nEnter the password to decrypt config.xml: ";
			$decrypt_password = chop(fgets($fp));
			$data = decrypt_data($configtxt, $decrypt_password);
			if (!strstr($data, "<freesense>")) {
				$data = "";
			}
			if ($data) {
				$fd = fopen("{$file_name}.tmp", "w");
				fwrite($fd, $data);
				fclose($fd);
				exec("/bin/mv '{$file_name}.tmp' '{$file_name}.decrypted'");
				echo "\n" . gettext("config.xml unlocked.") . "\n";
				fclose($fp);
				return "{$file_name}.decrypted";
			} else {
				echo "\n" . gettext("Invalid password entered. Please try again.") . "\n";
			}
		}
	}

	return false;
}

/* It holds every secret in the configuration, and root unserializes it. */
function config_cache_write(array $config) {
	$old_umask = umask(0077);
	$written = safe_write_file(config_cache_path(), serialize($config));
	@chmod(config_cache_path(), 0600);
	umask($old_umask);
	return $written;
}

/****f* config/generate_config_cache
 * NAME
 *   generate_config_cache - Write serialized configuration to cache.
 * INPUTS
 *   $config	- array containing current firewall configuration
 * RESULT
 *   boolean	- true on completion
 * 
 * @deprecated Retained for backwards compatibility with versions <= 2.8.1.
 ******/
function generate_config_cache($config) {
	global $g, $config_extra;

	if (!config_cache_write($config)) {
		return false;
	}

	/* Used for config.extra.xml */
	if (file_exists(private_state_dir() . '/config.extra.cache') && $config_extra) {
		safe_write_file(private_state_dir() . '/config.extra.cache', serialize($config_extra));
	}
	return true;
}

function discover_last_backup() {
	global $g;

	$backup_files = glob('/cf/conf/backup/*.xml');
	if (!is_array($backup_files)) {
		return false;
	}
	$backup_files = array_filter($backup_files,'is_file');
	natsort($backup_files);

	// check newest file first
	foreach (array_reverse($backup_files) as $file_name) {
		/* checking multiple backups when detecting invalid configuration
		 * upstream issue 11748 */
		if (empty(filesize($file_name))) {
			continue;
		}

		// Check for encrypted config.xml
		$backup_decrypted = encrypted_configxml($file_name);
		if (is_string($backup_decrypted)) {
			$file_name = $backup_decrypted;
		}

		$backup_config = parse_xml_config($file_name, g_get('xml_rootobj'));
		if (is_array($backup_config)) {
			return [
				'path' => $file_name,
				'config' => $backup_config
			];
		}
	}

	return false;
}

function restore_backup(string|array $backup) {
	if (is_array($backup)) {
		if (!is_string($backup['path']) || empty($backup['path'])) {
			return false;
		}
		$file = $backup['path'];

		if (is_array($backup['config']) && !empty($backup['config'])) {
			$conf = $backup['config'];
		} else {
			$conf = parse_xml_config($file, g_get('xml_rootobj'));
			if (!is_array($conf)) {
				return false;
			}
		}
	} else {
		$file = $backup;
		if (!file_exists($file)) {
			return false;
		}
		$conf = parse_xml_config($file, g_get('xml_rootobj'));
		if (!is_array($conf)) {
			return false;
		}
	}

	$data = file_get_contents($file);
	// restore RRD
	if ($conf['rrddata']) {
		restore_rrddata($conf);
		$data = clear_tagdata("rrd", $data);
	}
	// restore SSH keys
	if ($conf['sshdata']) {
		restore_sshdata($conf);
		$data = clear_tagdata("ssh", $data);
	}
	// restore additional data
	foreach (g_get('backuppath') as $bk => $path) {
		if (!is_array(array_get_path($conf, "{$bk}/{$bk}data/xmldatafile"))) {
			continue;
		}
		restore_xmldatafile($bk, $conf);
		$data = clear_tagdata($bk, $data);
	}

	$lockkey = lock('config', LOCK_EX);
	if (!isset($lockkey)) {
		return false;
	}
	if (!safe_write_file(g_get('cf_conf_path') . '/config.xml', $data)) {
		unlock($lockkey);
		return false;
	}
	// Configuration file has been replaced, remove the config cache.
	unlink_if_exists(config_cache_path());
	unlock($lockkey);

	// Defence-in-depth: a restored config (especially one imported from another
	// distribution) can leave the FreeBSD base user/group/shells database in a
	// state that makes the box unbootable or locks you out. Re-assert the base
	// OS accounts and console-menu login shell. Idempotent - a no-op on a
	// healthy restore.
	if (function_exists('freesense_config_sanitize_base_os')) {
		freesense_config_sanitize_base_os();
	} elseif (@is_readable('/etc/inc/config_import_guard.inc')) {
		require_once('config_import_guard.inc');
		freesense_config_sanitize_base_os();
	}

	disable_security_checks();

	return true;
}

/* If the config on disk had rrddata/xmldata tags already, remove that section first.
 * See upstream issue 8994,
 *     upstream issue 10508,
 *     upstream issue 11050 */
function clear_tagdata($tag, $data) {
	$data = preg_replace("/[[:blank:]]*<{$tag}data>.*<\\/{$tag}data>[[:blank:]]*\n*/s", "", $data);
	$data = preg_replace("/[[:blank:]]*<{$tag}data\\/>[[:blank:]]*\n*/", "", $data);

	return $data;
}

function restore_xmldatafile($type='voucher', $conf = false) {
	global $g;

	if (!$conf) {
		$conf = config_get_path('');
	}

	foreach ($conf[$type]["{$type}data"]["xmldatafile"] as $file) {
		$basename = basename($file['filename']);
		if (!cfg_filename_valid($basename)) {
			logger(LOG_ERR, localize_text('Skipping a file with an invalid name in the %s backup.', $type), LOG_PREFIX_CONFIG);
			continue;
		}
		/*
		 * A backup names the file, never where it goes: a path in the XML could
		 * write anywhere as root. If several paths are known, use the first with
		 * a matching file name, then the one the backup names if it is a known
		 * directory for this data, then the first.
		 */
		$paths = explode(',', trim($g['backuppath'][$type], '{}'));
		$dirname = dirname($paths[array_key_first($paths)]);
		$matched = false;
		foreach ($paths as $path) {
			if (basename($path) == $basename) {
				$dirname = dirname($path);
				$matched = true;
				break;
			}
		}
		if (!$matched && isset($file['path']) && in_array((string)$file['path'], array_map('dirname', $paths), true)) {
			$dirname = $file['path'];
		}

		$xmldata_file = "{$dirname}/{$basename}";
		if (!is_dir($dirname)) {
			safe_mkdir($dirname);
		}
		if (file_put_contents($xmldata_file, gzinflate(base64_decode($file['data']))) === false) {
			logger(LOG_CRIT, localize_text("Cannot write %s", $xmldata_file), LOG_PREFIX_CONFIG);
			continue;
		}
	}
}

function restore_rrddata($conf = false) {
	global $g, $input_errors;

	$rrdtool = g_get('rrdtool');

	if (!$conf) {
		$conf = config_get_path('');
	}

	foreach ($conf['rrddata']['rrddatafile'] as $rrd) {
		/* These names reach rrdtool commands, also in later upgrades. */
		if (!cfg_filename_valid(basename((string)$rrd['filename']))) {
			logger(LOG_ERR, localize_text('Skipping a graph with an invalid file name in the backup.'), LOG_PREFIX_CONFIG);
			continue;
		}
		if ($rrd['xmldata']) {
			$rrd_file = "{$g['vardb_path']}/rrd/" . basename($rrd['filename']);
			$xml_file = preg_replace('/\.rrd$/', ".xml", $rrd_file);
			if (file_put_contents($xml_file, gzinflate(base64_decode($rrd['xmldata']))) === false) {
				logger(LOG_CRIT, localize_text("Cannot write %s", $xml_file), LOG_PREFIX_CONFIG);
				continue;
			}
			$output = array();
			$status = null;
			exec("{$rrdtool} restore -f " . escapeshellarg($xml_file) . ' ' . escapeshellarg($rrd_file), $output, $status);
			if ($status) {
				logger(LOG_CRIT, localize_text("%s failed returning %s.", "{$rrdtool} restore -f '{$xml_file}' '{$rrd_file}'", strval($status)), LOG_PREFIX_CONFIG);
				continue;
			}
			unlink($xml_file);
		} else if ($rrd['data']) {
			$rrd_file = "{$g['vardb_path']}/rrd/" . basename($rrd['filename']);
			$rrd_fd = fopen($rrd_file, "w");
			if (!$rrd_fd) {
				logger(LOG_CRIT, localize_text("Cannot write %s", $rrd_file), LOG_PREFIX_CONFIG);
				continue;
			}
			$data = base64_decode($rrd['data']);
			/* Try to decompress the data. */
			$dcomp = @gzinflate($data);
			if ($dcomp) {
				/* If the decompression worked, write the decompressed data */
				if (fwrite($rrd_fd, $dcomp) === false) {
					logger(LOG_CRIT, localize_text("%s failed", "fwrite {$rrd_file}"), LOG_PREFIX_CONFIG);
					continue;
				}
			} else {
				/* If the decompression failed, it wasn't compressed, so write raw data */
				if (fwrite($rrd_fd, $data) === false) {
					logger(LOG_CRIT, localize_text("%s failed", "fwrite {$rrd_file}"), LOG_PREFIX_CONFIG);
					continue;
				}
			}
			if (fclose($rrd_fd) === false) {
				logger(LOG_CRIT, localize_text("%s failed", "fclose {$rrd_file}"), LOG_PREFIX_CONFIG);
				continue;
			}
		}
	}
}

function restore_sshdata($conf = false) {
	global $sshConfigDir;

	if (!$conf) {
		$conf = config_get_path('');
	}
	if (!is_array($conf) || !isset($conf["sshdata"]["sshkeyfile"]) ||
	    !is_array($conf["sshdata"]["sshkeyfile"])) {
		logger(LOG_WARNING, localize_text("Ignoring malformed SSH backup data"), LOG_PREFIX_CONFIG);
		return;
	}

	$oldmask = umask();
	foreach ($conf["sshdata"]["sshkeyfile"] as $sshkey) {
		if (!is_array($sshkey) || !isset($sshkey['filename'], $sshkey['xmldata']) ||
		    !is_string($sshkey['filename']) || !is_string($sshkey['xmldata']) ||
		    basename($sshkey['filename']) !== $sshkey['filename'] ||
		    !preg_match('/^ssh_host_(?:rsa|ecdsa|ed25519)_key(?:\.pub)?$/D',
		    $sshkey['filename'])) {
			logger(LOG_WARNING, localize_text("Ignoring malformed SSH key backup entry"), LOG_PREFIX_CONFIG);
			continue;
		}
		$decoded = base64_decode($sshkey['xmldata'], true);
		$keydata = is_string($decoded) ? @gzinflate($decoded) : false;
		if (!is_string($keydata) || $keydata === '') {
			logger(LOG_WARNING, localize_text("Ignoring invalid SSH key backup data for %s",
			    $sshkey['filename']), LOG_PREFIX_CONFIG);
			continue;
		}
		$keypath = "{$sshConfigDir}/{$sshkey['filename']}";
		if (str_ends_with($sshkey['filename'], '.pub')) {
			umask(0133);
		} else {
			umask(0177);
		}
		if (file_put_contents($keypath, $keydata) === false) {
			logger(LOG_CRIT, localize_text("Cannot write %s", $sshkey['filename']), LOG_PREFIX_CONFIG);
			continue;
		}
	}
	umask($oldmask);
}

/****f* config/parse_config_bootup
 * NAME
 *   parse_config_bootup - Bootup-specific configuration checks.
 * RESULT
 *   null
 ******/
function parse_config_bootup() {
	if (!config_read_file(true, false)) {
		die(gettext("Could not find a usable configuration file or it's backup! Exiting...."));
	}
	if ((float)config_get_path('version') > (float)g_get('latest_config')) {
		$product = g_get('product_label');
		echo <<<EOD


*******************************************************************************
* WARNING!                                                                    *
* The current configuration has been created with a newer version of {$product}  *
* than this one! This can lead to serious misbehavior and even security       *
* holes! You are urged to either upgrade to a newer version of {$product} or     *
* revert to the default configuration immediately!                            *
*******************************************************************************


EOD;
		}
	/* make alias table (for faster lookups) */
	alias_make_table();
}

/****f* config/conf_mount_rw
 * NAME
 *   conf_mount_rw - Mount filesystems read/write.
 * RESULT
 *   null
 ******/
/* mount flash card read/write */
function conf_mount_rw() {
	/* Obsoleted. Keep it here until all calls are removed */
	return;
}

/****f* config/conf_mount_ro
 * NAME
 *   conf_mount_ro - Mount filesystems readonly.
 * RESULT
 *   null
 ******/
function conf_mount_ro() {
	/* Obsoleted. Keep it here until all calls are removed */
	return;
}

/****f* config/convert_config
 * NAME
 *   convert_config - Attempt to update config.xml.
 * DESCRIPTION
 *   convert_config() reads the current global configuration
 *   and attempts to convert it to conform to the latest
 *   config.xml version. This allows major formatting changes
 *   to be made with a minimum of breakage.
 * RESULT
 *   null
 ******/
/* convert configuration, if necessary */
function convert_config() {
	/* FreeSense Fleet: policy Lock is for changes people make; it must never keep the configuration at an old version. */
	require_once('fleet_guard.inc');
	$fleet_was = fleet_lock_bypass();
	fleet_lock_bypass(true);
	try {
		convert_config_run();
	} finally {
		fleet_lock_bypass($fleet_was);
	}
}

function convert_config_run() {
	global $g;
	$now = date("H:i:s");
	logger(LOG_INFO, localize_text("Start Configuration upgrade at %s, set execution timeout to 15 minutes", $now), LOG_PREFIX_CONFIG);

	/* special case upgrades */
	/* fix every minute crontab bogons entry */
	$cron_config = config_get_path('cron');
	if (is_array($cron_config)) {
		$cron_item_count = count($cron_config['item']);
		for ($x = 0; $x < $cron_item_count; $x++) {
			if (stristr($cron_config['item'][$x]['command'], "rc.update_bogons.sh")) {
				if ($cron_config['item'][$x]['hour'] == "*") {
					$cron_config['item'][$x]['hour'] = "3";
					write_config(gettext("Updated bogon update frequency to 3am"));
					logger(LOG_INFO, localize_text("Updated bogon update frequency to 3am"), LOG_PREFIX_CONFIG);
				}
			}
		}
		config_set_path('cron', $cron_config);
	}

	// Save off config version
	$prev_version = config_get_path('version');

	include_once('auth.inc');
	include_once('upgrade_config.inc');
	if (file_exists("/etc/inc/upgrade_config_custom.inc")) {
		include_once("upgrade_config_custom.inc");
	}

	if (config_get_path('version') == g_get('latest_config')) {
		/* already at latest version */
		additional_config_upgrade();
		return;
	}

	$already_run = config_get_path('system/already_run_config_upgrade', []);

	/* Loop and run upgrade_VER_to_VER() until we're at current version */
	while (config_get_path('version') < g_get('latest_config')) {
		$cur = config_get_path('version') * 10;
		$next = $cur + 1;
		$migration_function = sprintf('upgrade_%03d_to_%03d', $cur,
		    $next);

		foreach (array("", "_custom") as $suffix) {
			$migration_function .= $suffix;
			if (!function_exists($migration_function)) {
				continue;
			}
			if (isset($already_run[$migration_function])) {
				config_del_path("system/already_run_config_upgrade/{$migration_function}");
			} else {
				$migration_function();
			}
		}
		config_set_path('version', sprintf('%.1f', $next / 10));
		if (is_platform_booting()) {
			echo ".";
		}
	}

	if ($prev_version != config_get_path('version')) {
		$now = date("H:i:s");
		logger(LOG_INFO, localize_text("Ended Configuration upgrade at %s", $now), LOG_PREFIX_CONFIG);

		write_config(sprintf(gettext('Upgraded config version level from %1$s to %2$s'), $prev_version, config_get_path('version')));
	}

	additional_config_upgrade();
}

/****f* config/safe_write_file
 * NAME
 *   safe_write_file - Write a file out atomically
 * DESCRIPTION
 *   safe_write_file() Writes a file out atomically by first writing to a
 *   new temporary file in the same directory, then renaming it over the
 *   original. An existing file keeps its permissions.
 * INPUTS
 *   $filename - string containing the filename of the file to write
 *   $content - string or array containing the file content to write to file
 *   $force_binary - unused, kept for callers. Writes are always binary.
 * RESULT
 *   boolean - true if successful, false if not
 ******/
function safe_write_file($file, $content, $force_binary = false) {
	$dir = realpath(dirname($file));
	if ($dir === false) {
		return false;
	}

	// tempnam() creates a new file at mode 0600 and never follows an existing path. It silently
	// falls back to the system directory on failure, where the rename below wouldn't be atomic.
	$tmp_file = @tempnam($dir, '.' . basename($file) . '.');
	if ($tmp_file === false) {
		return false;
	}
	if (dirname($tmp_file) !== $dir) {
		@unlink($tmp_file);
		return false;
	}

	$mode = is_file($file) ? (fileperms($file) & 0777) : (0666 & ~umask());
	$data = is_array($content) ? implode("\n", $content) . (empty($content) ? '' : "\n") : (string)$content;

	$fd = fopen($tmp_file, 'wb');
	if (!$fd) {
		@unlink($tmp_file);
		return false;
	}
	$length = strlen($data);
	for ($offset = 0; $offset < $length; $offset += $written) {
		$written = fwrite($fd, substr($data, $offset));
		if (!$written) {
			fclose($fd);
			@unlink($tmp_file);
			return false;
		}
	}
	// fsync implies fflush
	if (!fsync($fd)) {
		// Unable to sync temp file to storage
		fclose($fd);
		@unlink($tmp_file);
		return false;
	}
	fclose($fd);

	if (!chmod($tmp_file, $mode) || !rename($tmp_file, $file)) {
		// Unable to move temporary file to original
		@unlink($tmp_file);
		return false;
	}

	$dir_fd = fopen($dir, 'r');
	if (!$dir_fd) {
		// Unable to open temporary file directory for sync
		return false;
	}
	if (!fsync($dir_fd)) {
		// Unable to sync directory
		fclose($dir_fd);
		return false;
	}
	fclose($dir_fd);

	return true;
}

/****f* config/write_config
 * NAME
 *   write_config - Backup and write the firewall configuration.
 * DESCRIPTION
 *   write_config() handles backing up the current configuration,
 *   applying changes, and regenerating the configuration cache.
 * INPUTS
 *   $desc	- string containing the a description of configuration changes
 *   $backup	- boolean: do not back up current configuration if false.
 *   $write_config_only	- boolean: do not sync or reload anything; just save the configuration if true.
 * RESULT
 *   null
 ******/
/* save the system configuration */
function write_config($desc="Unknown", $backup = true, $write_config_only = false) {
	global $g;

	if (!is_string($desc) || (strlen(trim($desc)) < 1)) {
		$desc="Unknown";
	}

	// Certain strings may be embedded in the $desc (reason) parameter to trigger certain behavior.
	// If detected, those strings are removed and a variable set.
	$doacb = true;
	$manual_acb = false;
	$rcnt = 0;

	$desc = str_replace("-MaNuAlBaCkUp", "", $desc, $rcnt);
	if ($rcnt > 0) {
		// Manual backups require special processing on the server
		$manual_acb = true;
	}

	$rcnt = 0;
	$desc = str_replace("-NoReMoTeBaCkUp", "", $desc, $rcnt);
	if ($rcnt > 0) {
		// No ACB will be performed if this string is detected
		$doacb = false;
	}

	/*
	* Syncing vouchers happens every minute and sometimes multiple times. We don't
	* want to fill up our db with a lot of the same config so just ignore that case.
	*/
	if((strpos($desc, 'Syncing vouchers') !== false ||
		strpos($desc, 'Captive Portal Voucher database synchronized') !== false) ) {
		$doacb = false;
	}

	if (!empty($_SERVER['REMOTE_ADDR'])) {
		@phpsession_begin();
		if (!empty($_SESSION['Username']) && ($_SESSION['Username'] != "admin")) {
			$user = getUserEntry($_SESSION['Username']);
			$user = $user['item'];
			if (is_array($user) && userHasPrivilege($user, "user-config-readonly")) {
				logger(LOG_EMERG, localize_text("Save config permission denied by the 'User - Config: Deny Config Write' permission for user '%s'.", get_config_user()), LOG_PREFIX_CONFIG, LOG_AUTHPRIV);
				phpsession_end(true);
				return false;
			}
		}
		if (!isset($argc)) {
			phpsession_end(true);
		}
	}

	if (config_path_enabled('', 'reset_factory_defaults')) {
		/*
		   We have put a default config.xml on disk and are about to reboot
		   or reload it. Do not let any system or package code try to save
		   state to config because that would overwrite the default config
		   with the running config.
		*/
		return false;
	}

	/* FreeSense Fleet: a policy rule in Lock mode refuses a save that would break it (fleet_guard.inc). */
	if (file_exists('/cf/conf/fleet/policy-bundle.json')) {
		require_once('fleet_guard.inc');
		$fleet_blocked = fleet_lock_refusal();
		if ($fleet_blocked !== null) {
			logger(LOG_WARNING, localize_text('Configuration save refused: %s', $fleet_blocked), LOG_PREFIX_CONFIG);
			file_notice('fleet-lock', $fleet_blocked, 'Fleet', '', 1, true);
			$GLOBALS['fleet_lock_blocked'] = $fleet_blocked;
			/* Drop the refused change from memory too. */
			config_read_file(true, false);
			return false;
		}
	}

	if ($backup) {
		backup_config();
	}

	if ($desc == "Unknown") {
		file_notice("config.xml", gettext(
		    'WARNING: write_config() was called without description'));
	}
	config_set_path('revision', make_config_revision_entry($desc));

	// write the config file
	$write_result = config_write_file();
	if ($write_result !== true) {
		file_notice("config.xml", $write_result . PHP_EOL);
		return -1;
	}

	if (config_get_path('syslog/logconfigchanges') != "disabled") {
		logger(LOG_NOTICE, localize_text('Configuration Change: %s', config_get_path('revision/description')), LOG_PREFIX_CONFIG);
	}

	cleanup_backupcache(true);

	/* re-read configuration */
	/* NOTE: We assume that the file can be parsed since we wrote it. */
	config_read_file(true, false);

	/* Queue an on-change remote backup. This only touches a flag file; the
	   upload runs from cron so a save never waits on the network. */
	if ($doacb && config_path_enabled('remotebackup') &&
	    config_path_enabled('remotebackup', 'onchange')) {
		@touch('/var/run/remote_backup.pending');
	}

	if ($write_config_only) {
		return config_get_path('');
	}

	unlink_if_exists("/usr/local/pkg/pf/carp_sync_client.php");

	/* sync carp entries to other firewalls */
	carp_sync_client();

	if (is_dir("/usr/local/pkg/write_config")) {
		/* process packager manager custom rules */
		run_plugins("/usr/local/pkg/write_config/");
	}

	/* FreeSense: AutoConfigBackup removed (it uploaded the config to
	   a vendor cloud endpoint on every save). No config phone-home. */

	return config_get_path('');
}

/****f* config/reset_factory_defaults
 * NAME
 *   reset_factory_defaults - Reset the system to its default configuration.
 * RESULT
 *   integer	- indicates completion
 ******/
function reset_factory_defaults($lock = false, $reboot_required = true) {
	global $g;

	/* Remove all additional packages */
	foreach (get_pkg_info('all', true, true) as $pkg) {
		if (is_system_default_package($pkg['name'])) {
			continue;
		}
		if (!pkg_valid_name($pkg['name'])) {
			continue;
		}
		mwexec("/bin/sh /usr/local/sbin/{$g['product_name']}-upgrade -r " . escapeshellarg($pkg['name']) . " -f");
	}

	/*
	   Let write_config know that we are awaiting reload of the current config
	   to factory defaults. Either the system is about to reboot, throwing away
	   the current in-memory config as it shuts down, or the in-memory config
	   is about to be reloaded on-the-fly by parse_config.

	   In both cases, we want to ensure that write_config does not flush the
	   in-memory config back to disk.
	*/
	config_set_path('reset_factory_defaults', true);

	/* create conf directory, if necessary */
	safe_mkdir(g_get('cf_conf_path'));

	if (!$lock) {
		$lockkey = lock('config', LOCK_EX);
	}

	/* clear out /conf */
	$dh = opendir(g_get('conf_path'));
	while ($filename = readdir($dh)) {
		if (($filename != ".") && ($filename != "..") &&
		    (!is_dir(g_get('conf_path') . "/" . $filename))) {
			if ($filename == "enableserial_force")
				continue;
			unlink_if_exists(g_get('conf_path') . "/" . $filename);
		}
	}
	closedir($dh);
	// Configuration file is being replaced, remove the config cache.
	unlink_if_exists(config_cache_path());

	/* copy default configuration */
	copy("{$g['conf_default_path']}/config.xml", "{$g['cf_conf_path']}/config.xml");

	if (!$lock) {
		unlock($lockkey);
	}

	disable_security_checks();

	/* call the wizard */
	if ($reboot_required) {
		// If we need a reboot first then touch a different trigger file.
		touch("/conf/trigger_initial_wizard_after_reboot");
	} else {
		touch("/conf/trigger_initial_wizard");
	}
	console_configure();
	return 0;
}

/* Whether the signed-in WebGUI user has "Deny Config Write". Never true outside a web request. */
function config_write_denied(): bool {
	if (empty($_SERVER['REMOTE_ADDR'])) {
		return false;
	}
	@phpsession_begin();
	$name = $_SESSION['Username'] ?? '';
	phpsession_end(true);
	if (($name === '') || ($name === 'admin')) {
		return false;
	}
	$user = getUserEntry($name)['item'] ?? null;
	if (is_array($user) && userHasPrivilege($user, 'user-config-readonly')) {
		logger(LOG_EMERG, localize_text("Replacing the configuration denied by the 'User - Config: Deny Config Write' permission for user '%s'.", $name));
		return true;
	}
	return false;
}

/*
 * FreeSense Fleet: what a restore of the configuration in $path may install:
 * $path, a private copy that keeps this firewall's membership (delete it
 * after use), or null when it cannot be used (policy Lock: the reason is in
 * $GLOBALS['fleet_lock_blocked']). Without Fleet it is always $path.
 */
function config_fleet_candidate(string $path): ?string {
	if ((config_get_path('fleet/node_id', '') === '') && (strpos((string)file_get_contents($path), '<fleet>') === false)) {
		return $path;
	}
	require_once('fleet_agent.inc');
	return fleet_restore_prepare($path);
}

/* $keep_fleet false: install $path exactly as it is (Fleet's own restores). */
function config_restore(string $path, string $descr, bool $keep_fleet = true): bool {
	global $config;

	if (config_write_denied() || !file_exists($path)) {
		return false;
	}
	$source = $keep_fleet ? config_fleet_candidate($path) : $path;
	if ($source === null) {
		return false;
	}
	try {
		return config_restore_file($source, $descr);
	} finally {
		if ($source !== $path) {
			@unlink($source);
		}
	}
}

function config_restore_file(string $path, string $descr): bool {
	global $config;

	if (!backup_config()) {
		return false;
	}
	require_once('package_restore.inc');
	$old_package_signature =
	    freesense_package_restore_inventory_signature($config);

	$lockkey = lock('config', LOCK_EX);
	if (!isset($lockkey)) {
		return false;
	}
	// Configuration file is being replaced, remove the config cache.
	unlink_if_exists(config_cache_path());
	$copy_result = copy($path, g_get('cf_conf_path') . '/config.xml');
	unlock($lockkey);

	if ($copy_result) {
		disable_security_checks();
		config_read_file(true, false);
		write_config(sprintf(gettext('Reverted to "%s"'), $descr), false);
		$new_package_signature =
		    freesense_package_restore_inventory_signature($config);
		if ($old_package_signature !== $new_package_signature) {
			$prepared = freesense_package_restore_prepare_active(
			    null, 'configuration-history', true);
			if ($prepared !== false) {
				mwexec_bg("/etc/rc.package_reinstall_all");
			}
		}
		return true;
	}

	return false;
}

function config_install($conffile) {
	global $g;

	if (config_write_denied() || !file_exists($conffile)) {
		return 1;
	}

	if (!config_validate("{$conffile}")) {
		return 1;
	}
	$source = config_fleet_candidate($conffile);
	if ($source === null) {
		return 1;
	}

	if (is_platform_booting()) {
		echo gettext("Installing configuration...") . "\n";
	} else {
		logger(LOG_INFO, localize_text("Installing configuration ...."), LOG_PREFIX_CONFIG);
	}

	$lockkey = lock('config', LOCK_EX);
	if (!isset($lockkey)) {
		if ($source !== $conffile) {
			@unlink($source);
		}
		return 1;
	}
	// Configuration file is being replaced, remove the config cache.
	unlink_if_exists(config_cache_path());
	$copy_result = copy($source, "{$g['conf_path']}/config.xml");
	unlock($lockkey);
	if ($source !== $conffile) {
		@unlink($source);
	}

	if ($copy_result) {
		disable_security_checks();
		return 0;
	}

	return 1;
}

/*
 * Disable security checks for DNS rebind and HTTP referrer until next time
 * they pass (or reboot), to aid in preventing accidental lockout when
 * restoring settings like hostname, domain, IP addresses, and settings
 * related to the DNS rebind and HTTP referrer checks.
 * Intended for use when restoring a configuration or directly
 * modifying config.xml without an unconditional reboot.
 */
function disable_security_checks() {
	$path = private_state_dir('webgui') . '/recovery';
	if (file_put_contents_private($path, (string)(time() + 900)) === false) {
		logger(LOG_ERR, gettext('Could not enable temporary WebUI recovery access.'));
	}
}

/* Restores security checks. Should be called after all succeed. */
function restore_security_checks() {
	unlink_if_exists(private_state_dir('webgui') . '/recovery');
}

/* Returns status of security check temporary disable. */
function security_checks_disabled() {
	$path = private_state_dir('webgui') . '/recovery';
	clearstatcache(true, $path);
	$stat = @lstat($path);
	if (($stat === false) || (($stat['mode'] & 0170000) !== 0100000) ||
	    ($stat['uid'] !== 0) || (($stat['mode'] & 0077) !== 0)) {
		return false;
	}
	$expires = @file_get_contents($path);
	return is_string($expires) && ctype_digit($expires) &&
	    ((int)$expires > time()) && ((int)$expires <= time() + 900);
}

function config_validate($conffile) {

	global $g, $xmlerr;

	$xml_parser = xml_parser_create();

	if (!($fp = fopen($conffile, "r"))) {
		$xmlerr = gettext("XML error: unable to open file");
		return false;
	}

	while ($data = fread($fp, 4096)) {
		if (!xml_parse($xml_parser, $data, feof($fp))) {
			$xmlerr = sprintf(gettext('%1$s at line %2$d'),
						xml_error_string(xml_get_error_code($xml_parser)),
						xml_get_current_line_number($xml_parser));
			return false;
		}
	}

	fclose($fp);

	return true;
}

function cleanup_backupcache($lock = false) {
	global $g;
	$i = false;

	$revisions = config_get_path('system/backupcount');
	$revisions = intval(is_numericint($revisions) ? $revisions : g_get('default_config_backup_count'));

	if (!$lock) {
		$lockkey = lock('config');
	}

	$backups = get_backups();
	if ($backups) {
		$baktimes = $backups['versions'];
		unset($backups['versions']);
	} else {
		$backups = array();
		$baktimes = array();
	}
	$newbaks = array();
	$bakfiles = glob(g_get('cf_conf_path') . "/backup/config-*");
	$tocache = array();

	// Check for backups in the directory not represented in the cache.
	foreach ($bakfiles as $backup) {
		$backupsize = filesize($backup);
		if ($backupsize == 0) {
			unlink($backup);
			continue;
		}
		$backupexp = explode('-', $backup);
		$backupexp = explode('.', array_pop($backupexp));
		$tocheck = array_shift($backupexp);
		unset($backupexp);
		if (!in_array($tocheck, $baktimes)) {
			$i = true;
			if (is_platform_booting()) {
				echo ".";
			}
			try {
				$newxml = parse_xml_config($backup, array(g_get('xml_rootobj'), 'freesense'));
			} catch (Exception $exc) {
				logger(LOG_ERR, localize_text("The backup cache file %s is corrupted. Parser error message: %s", $backup, $exc->getMessage()), LOG_PREFIX_CONFIG);
				$newxml = "-1";
			}

			if ($newxml == "-1") {
				logger(LOG_ERR, localize_text("The backup cache file %s is corrupted. Unlinking.", $backup), LOG_PREFIX_CONFIG);
				unlink($backup);
				continue;
			}
			if ($newxml['revision']['description'] == "") {
				$newxml['revision']['description'] = "Unknown";
			}
			if ($newxml['version'] == "") {
				$newxml['version'] = "?";
			}
			$tocache[$tocheck] = array('description' => $newxml['revision']['description'], 'version' => $newxml['version'], 'filesize' => $backupsize);
		}
	}
	foreach ($backups as $checkbak) {
		if (count(preg_grep('/' . $checkbak['time'] . '/i', $bakfiles)) != 0) {
			$newbaks[] = $checkbak;
		} else {
			$i = true;
			if (is_platform_booting()) print " " . $tocheck . "r";
		}
	}
	foreach ($newbaks as $todo) {
		$tocache[$todo['time']] = array('description' => $todo['description'], 'version' => $todo['version'], 'filesize' => $todo['filesize']);
	}
	if (is_int($revisions) and (count($tocache) > $revisions)) {
		$toslice = array_slice(array_keys($tocache), 0, $revisions);
		$newcache = array();
		foreach ($toslice as $sliced) {
			$newcache[$sliced] = $tocache[$sliced];
		}
		foreach ($tocache as $version => $versioninfo) {
			if (!in_array($version, array_keys($newcache))) {
				unlink_if_exists(g_get('conf_path') . '/backup/config-' . $version . '.xml');
			}
		}
		$tocache = $newcache;
	}
	safe_write_file(g_get('cf_conf_path') . '/backup/backup.cache', serialize($tocache));

	if (!$lock) {
		unlock($lockkey);
	}
}

function get_backups() {
	global $g;
	if (file_exists("{$g['cf_conf_path']}/backup/backup.cache")) {
		$confvers = unserialize_data(file_get_contents("{$g['cf_conf_path']}/backup/backup.cache"), []);
		$bakvers = array_keys($confvers);
		$toreturn = array();
		sort($bakvers);
		foreach (array_reverse($bakvers) as $bakver) {
			/* entries cached before backup_config() recorded the size have filesize false */
			$size = $confvers[$bakver]['filesize'] ?: (int)@filesize("{$g['cf_conf_path']}/backup/config-{$bakver}.xml");
			$toreturn[] = array('time' => $bakver, 'description' => $confvers[$bakver]['description'], 'version' => $confvers[$bakver]['version'], 'filesize' => $size);
		}
	} else {
		return false;
	}
	$toreturn['versions'] = $bakvers;
	return $toreturn;
}

function backup_config(): bool
{
	$backup_dir = g_get('cf_conf_path') . '/backup';

	/* Create backup directory if needed */
	safe_mkdir($backup_dir);

	/* Generate config backup file name */
	$backup_time = config_get_path('revision/time', 0);
	$backup_file = $backup_dir . '/config-' . $backup_time . '.xml';

	/* Handle backup cache */
	$bakdesc = config_get_path('revision/description', 'Unknown');
	$bakver = config_get_path('version', "?");
	if (file_exists(g_get('cf_conf_path') . '/backup/backup.cache')) {
		$backupcache = unserialize_data(file_get_contents(g_get('cf_conf_path') . '/backup/backup.cache'), []);
	} else {
		$backupcache = array();
	}

	/* Do the backup (first, so the cache records its real size) */
	$written = safe_write_file($backup_file, file_get_contents(g_get('cf_conf_path') . '/config.xml'));
	clearstatcache(true, $backup_file);

	$backupcache[$backup_time] = array('description' => $bakdesc, 'version' => $bakver, 'filesize' => (int)@filesize($backup_file));
	safe_write_file(g_get('cf_conf_path') . '/backup/backup.cache', serialize($backupcache));

	return $written;
}

function backup_info($backup_info, $number) {
	if ($backup_info['time'] != 0) {
		$date = date(gettext("n/j/y H:i:s"), $backup_info['time']);
	} else {
		$date = gettext("Unknown");
	}

	list($page, $reason) = explode(": ", $backup_info['description'], 2);
	if (empty($reason)) {
		$reason = $page;
		$page = gettext("Unknown Page");
	}

	$backup_info = sprintf("%02d", $number) . ". {$date}\tv{$backup_info['version']}\t{$page}\n";
	if ($reason) {
		$backup_info .= "    {$reason}\n";
	}
	return $backup_info;
}

function set_device_perms() {
	$devices = array(
		'pf' => array(
			'user' => 'root',
			'group' => 'proxy',
			'mode' => 0660),
		);

	foreach ($devices as $name => $attr) {
		$path = "/dev/{$name}";
		if (file_exists($path)) {
			chown($path, $attr['user']);
			chgrp($path, $attr['group']);
			chmod($path, $attr['mode']);
		}
	}
}

function get_config_user() {
	if (empty($_SESSION["Username"])) {
		$username = getenv("USER");
		if (empty($conuser) || $conuser == "root") {
			$username = "(system)";
		}
	} else {
		$username = $_SESSION["Username"];
	}

	if (!empty($_SERVER['REMOTE_ADDR'])) {
		$username .= '@' . get_user_remote_address() . get_user_remote_authsource();
	}

	return $username;
}

function make_config_revision_entry($desc = null, $override_user = null) {
	if (empty($override_user)) {
		$username = get_config_user();
	} else {
		$username = $override_user;
	}

	$revision = array();

	/* make sure the clock settings are plausible */
	if (time() > mktime(0, 0, 0, 9, 1, 2004)) {
		$revision['time'] = time();
	}

	/* Log the running script so it's not entirely unlogged what changed */
	if ($desc == "Unknown") {
		$desc = sprintf(gettext("%s made unknown change"), $_SERVER['SCRIPT_NAME']);
	}
	if (!empty($desc)) {
		$revision['description'] = "{$username}: " . $desc;
	}
	$revision['username'] = $username;
	return $revision;
}

function FreeSense_clear_globals() {
	global $config, $g, $FilterIfList, $GatewaysList, $filterdns, $aliases, $aliastable;

	$error = error_get_last();

	// Errors generated by user code (diag_commands.php) are identified by path and not added to notices
	$is_user_code = preg_match('|^' . preg_quote(g_get('tmp_path_user_code')) . '/[^/]{1,16}$|', (string)($error['file'] ?? ''));

	if (!is_null($error)) {
		if (in_array($error['type'], array(E_ERROR, E_COMPILE_ERROR, E_CORE_ERROR, E_RECOVERABLE_ERROR))) {
			$errortype = "error";
		} elseif ($error['type'] != E_NOTICE) {
			$errortype = "warning";
		}
		$errorstr = "PHP " . strtoupper($errortype) . ": " .
				"Type: {$error['type']}, " .
				"File: {$error['file']}, " .
				"Line: {$error['line']}, " .
				"Message: {$error['message']}";

		if (!$is_user_code) {
			if (($errortype == "error") ||
			    (g_get('debug') &&
			    ($errortype = "warning"))) {
				print('<pre style="white-space: pre-wrap;">' . htmlentities($errorstr) . '</pre>');
				logger(LOG_ERR, $errorstr);
				file_notice("php{$errortype}", $errorstr, "PHP {$errortype}s");
			}
		} else {
			print(str_replace(',', "\n", $errorstr));
		}
	}

	if (isset($FilterIfList)) {
		unset($FilterIfList);
	}

	if (isset($GatewaysList)) {
		unset($GatewaysList);
	}

	/* Used for the hostname dns resolver */
	if (isset($filterdns)) {
		unset($filterdns);
	}

	/* Used for aliases and interface macros */
	if (isset($aliases)) {
		unset($aliases);
	}
	if (isset($aliastable)) {
		unset($aliastable);
	}

	unset($config);
}

function log_invalid_config_path(string $path) {
	g_set('debug', true, true);
	logger(LOG_WARNING, localize_text('config warning: invalid path%s', " \"{$path}\""), LOG_PREFIX_CONFIG);
	g_unset('debug');
}

/**
 * Initialize the leaf node as an array. Any scalars in the path, including the
 * leaf node, are overridden with an array.
 * 
 * @param string $path Path with '/' separators
 */
function config_init_path(string $path) {
	// safety check in case $path was called with null keys
	if (str_ends_with(trim($path), '/') || str_contains($path, '//')) {
		log_invalid_config_path($path);
		return false;
	}
	global $config;
	return array_init_path($config, $path);
}

/**
 * Return a value specified by path in the config, if it exists.
 * 
 * @param string $path Path with '/' separators
 * @param mixed $default Value to return if the path is not found
 * 
 * @return mixed Value at path or $default if the path does not exist or if the
 *               path keys an empty string and $default is non-null
 */
function config_get_path(string $path, $default = null) {
	// safety check in case $path was called with null keys
	if (str_ends_with(trim($path), '/') || str_contains($path, '//')) {
		log_invalid_config_path($path);
		return $default;
	}
	global $config;
	return is_array($config) ? array_get_path($config, $path, $default) : $default;
}

/**
 * Set a value by path in the config, creating arrays for intermediary keys as
 * necessary. If the path cannot be reached because an intermediary exists but
 * is not empty or an array, return $default.
 * 
 * @param string $path Path with '/' separators
 * @param mixed $val Value to set
 * @param mixed $default Value to return if the path is not found
 * 
 * @return mixed $val or $default if the path prefix does not exist
 */
function config_set_path(string $path, $value, $default = null) {
	// safety check in case $path was called with null keys
	if (str_contains($path, '//')) {
		log_invalid_config_path($path);
		return $default;
	}
	global $config;

	if ($path == '') {
		if (!is_array($value)) {
			return $default;
		}
		if (!is_array($config)) {
			// initialize $config when it's being completely replaced
			$config = [];
		}
	} elseif ($path == '/') {
		// prevent unintentionally treating $config as a list array
		return $default;
	}

	return is_array($config) ? array_set_path($config, $path, $value, $default) : $default;
}

/**
 * Determine whether a path in the config has a non-null value keyed by
 * $enable_key. Some parts of the config historically identify services as
 * enabled by having a key to a non-null value named 'enable', and checking it
 * with isset(). This can be counter-intuitive as isset() will return true if
 * the array element is any non-null value that evaluates to false.
 * 
 * @param string $path Path with '/' separators
 * @param string $enable_key Optional alternative key value for the enable key
 * 
 * @return mixed|bool true if $enable_key exists in the array at $path, and has
 *                    a non-null value, otherwise false; or $default if the
 *                    path prefix does not exist.
 */
function config_path_enabled(string $path, $enable_key = "enable", $default = false) {
	// safety check in case $path was called with null keys
	if (str_ends_with(trim($path), '/') || str_contains($path, '//')) {
		log_invalid_config_path($path);
		return $default;
	}
	global $config;
	return is_array($config) ? array_path_enabled($config, $path, $enable_key, $default) : $default;
}

/**
 * Remove a key from the config by path.
 * 
 * @param string $path Path with '/' separators
 * 
 * @return mixed|array Copy of the removed value or null; or $default if the
 *                     path prefix does not exist.
 */
function config_del_path(string $path, $default = null) {
	// safety check in case $path was called with null keys
	if (str_ends_with(trim($path), '/') || str_contains($path, '//')) {
		log_invalid_config_path($path);
		return $default;
	}
	global $config;
	return is_array($config) ? array_del_path($config, $path, $default) : $default;
}

/**
 * Writes the in-memory configuration to config.xml.
 *
 * @return bool|string True if the config.xml file was successfully
 *                     written; otherwise an error string.
 */
function config_write_file() {
		// generate configuration XML
		$tmp_config = config_get_path('');
		if (!is_array($tmp_config)) {
			return gettext("Config contents could not be saved. Config is empty!");
		}

		// write configuration XML
		$lockkey = lock('config', LOCK_EX);
		if (!isset($lockkey)) {
			return gettext("Config contents could not be saved. Could not create temporary file!");
		}
		$result = safe_write_file(g_get('cf_conf_path') . "/config.xml", dump_xml_config($tmp_config, g_get('xml_rootobj')));

		if (!$result) {
			unlock($lockkey);
			return sprintf(gettext('Unable to open %1$s for writing.'), g_get('cf_conf_path') . '/config.xml');
		}

		// Configuration file has been replaced, remove the config cache.
		unlink_if_exists(config_cache_path());

		// Release the config lock only after the cache is removed to
		// indicate to parallel scripts that the cache, if read while
		// the config is still being written, would be outdated.
		unlock($lockkey);

		// success
		return true;
}

/**
 * Returns the path of the config cache. What this file holds becomes the running config, so it lives
 * where only root can write. It must never be in a world-writable directory such as /tmp or /var/run.
 */
function config_cache_path(): string {
	return private_state_dir() . '/config.cache';
}

/**
 * Takes a non-blocking shared lock on config.lock.
 *
 * @return resource|null The lock handle to pass to unlock(), or null when a
 *                       writer holds the exclusive config lock.
 */
function config_cache_lock() {
	$fp = @fopen(lock_file_path('config'), 'ce');
	if ($fp === false) {
		return null;
	}
	if (!flock($fp, LOCK_SH | LOCK_NB)) {
		fclose($fp);
		return null;
	}

	return $fp;
}

/**
 * Reloads the in-memory configuration with config.xml.
 *
 * @param bool $use_backup If True, try to restore config backups
 *                         when a valid config.xml is not available.
 * @param bool $use_cache If True, try to use the config cache file.
 *
 * @return bool True if the configuration was successfully reloaded.
 */
function config_read_file(bool $use_backup = false, bool $use_cache = true) {
	/* We leave calls to file_notice() for the end before returning.
	 * This mitigates the potential for PHP errors to interfere with
	 * the config recovery. */

	$config_read = function (bool $_use_cache = true): bool {
		$cache_file_path = config_cache_path();
		$config_file_path = g_get('conf_path') . '/config.xml';

		/* Writers replace config.xml and remove the cache while holding an
		 * exclusive lock on config.lock, and never delete the lock file, so
		 * its existence says nothing. Probe it with a non-blocking shared
		 * lock instead: if that fails a write is in progress and the cache
		 * must be neither read nor rewritten. Holding the shared lock until
		 * the cache is written also prevents a parse of the old config.xml
		 * from being cached after a writer has removed the cache. */
		$cache_lock = config_cache_lock();
		if ($cache_lock === null) {
			$_use_cache = false;
		}

		// A cache this process doesn't own wasn't written by the system, so it can't be trusted.
		if ($_use_cache && file_exists($cache_file_path) && (filesize($cache_file_path) > 0) &&
		    (fileowner($cache_file_path) === posix_geteuid())) {
			$cache_modified_time = filemtime($cache_file_path);
			$config_modified_time = 0;
			if (file_exists($config_file_path) && (filesize($config_file_path) > 0)) {
				$config_modified_time = filemtime($config_file_path);
			}

			// The cache is only valid if it's not older than the config.
			if ($cache_modified_time < $config_modified_time) {
				$_use_cache = false;
			}
		} else {
			$_use_cache = false;
		}

		$update_cache = false;
		$parsed_config = null;
		if ($_use_cache) {
			$parsed_config = @file_get_contents($cache_file_path);
			if (is_string($parsed_config)) {
				$parsed_config = unserialize($parsed_config, ['allowed_classes' => false]);
			}
		}

		if (!is_array($parsed_config)) {
			$parsed_config = parse_xml_config($config_file_path, [g_get('xml_rootobj')]);
			$update_cache = ($cache_lock !== null);
		}

		$result = false;
		if (is_array($parsed_config) && !empty($parsed_config) &&
			is_array(config_set_path('', $parsed_config))) {
			if ($update_cache) {
				config_cache_write($parsed_config);
			}
			$result = true;
		}
		unlock($cache_lock);

		return $result;
	};

	global $config_parsed;
	$config_parsed = false;

	$config_parsed = $config_read($use_cache);

	if ($config_parsed || !$use_backup) {
		if (!$config_parsed) {
			$log_message = gettext("A valid config file could not be found.");
			logger(LOG_CRIT, $log_message, LOG_PREFIX_CONFIG);
			file_notice("config.xml", $log_message, "FreeSenseConfigurator", "", 1, true);
		}
		return $config_parsed;
	}

	logger(LOG_CRIT, localize_text("A valid config file backup could not be found."), LOG_PREFIX_CONFIG);
	if (file_exists(g_get('conf_path') . '/config.xml')) {
		// adapted from write_config()
		copy((g_get('conf_path') . '/config.xml'), (g_get('conf_path') . '/config.xml.bad'));
		logger(LOG_INFO, localize_text("The failed configuration file has been saved to ", g_get('conf_path') . '/config.xml.bad'), LOG_PREFIX_CONFIG);
	}

	if (is_platform_booting()) {
		// adapted from parse_config() and parse_config_bootup()
		if (is_cli_sapi()) {
			echo ".";
		}

		// adapted from write_config()
		$log_message = "\n\n************** " . gettext("WARNING") . " **************";
		$log_message .= "\n\n " . gettext("Configuration could not be validated. A previous configuration was restored.");
		$log_message .= "\n\n " . gettext("The failed configuration file has been saved to ") . (g_get('conf_path') . '/config.xml.bad') . "\n\n";
		echo $log_message;
	}

	$last_backup = discover_last_backup();
	if (!is_array($last_backup)) {
		$log_message = gettext("A valid config file backup could not be found.");
		logger(LOG_CRIT, $log_message, LOG_PREFIX_CONFIG);

		// adapted from parse_config() - alternatively it could return false
		die($log_message);
	}

	if (restore_backup($last_backup)) {
		// update in-memory config and generate a cache file
		$config_parsed = $config_read();
		if ($config_parsed) {
			$log_message = sprintf(gettext('Restored "%1$s" because "%2$s" is invalid or does not exist.'),
			    $last_backup['path'], (g_get('cf_conf_path') . '/config.xml')
			);
			$log_message .= ' ' . gettext('Currently running PHP scripts may encounter errors.');
			logger(LOG_WARNING, $log_message, LOG_PREFIX_CONFIG);

			// adapted from parse_config()
			file_notice("config.xml", $log_message, "FreeSenseConfigurator", "", 1, true);
		} else {
			$log_message = gettext("A valid config file could not be recovered.");
			$log_message .= ' ' . gettext('Currently running PHP scripts may encounter errors.');
			logger(LOG_CRIT, $log_message, LOG_PREFIX_CONFIG);

			// adapted from parse_config()
			die($log_message);
		}
	}

	return $config_parsed;
}

/**
 * Initialize the config path.
 * 
 * @param array $keys The path as an array of keys.
 * 
 * @deprecated Retained for backwards compatibility with versions <= 24.03.
 * 
 * @see config_init_path() Uses a string path.
 */
function init_config_arr($keys) {
	config_init_path(implode('/', $keys));
}

register_shutdown_function('FreeSense_clear_globals');
