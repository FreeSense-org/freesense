<?php
/*
 * pkg-utils.inc
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2005-2006 Colin Smith (ethethlay@gmail.com)
 * Copyright (c) 2004-2013 BSD Perimeter
 * Copyright (c) 2013-2016 Electric Sheep Fencing
 * Copyright (c) 2014-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2025-2026 The FreeSense Project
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

require_once("globals.inc");
require_once("service-utils.inc");
require_once("/usr/local/www/includes/functions.inc.php");
require_once("xmlparse.inc");
require_once("freesense-utils.inc");
require_once("package_restore.inc");
require_once("package_registration.inc");

if (!function_exists("pkg_debug")) {
	/* set up logging if needed */
	function pkg_debug($msg) {
		global $g, $fd_log;

		if (!g_get('debug')) {
			return;
		}

		if (!$fd_log) {
			$fd_log = fopen("{$g['tmp_path']}/pkg_mgr_debug.log",
			    "w");
		}

		if (!$fd_log) {
			update_status(gettext("Warning, could not open log " .
			    "for writing.") . "\n");
			return;
		}
		@fwrite($fd_log, $msg);
	}
}

/* Validate if pkg name is valid */
function pkg_valid_name($pkgname) {
	global $g;

	$pattern = "/^{$g['pkg_prefix']}[a-zA-Z0-9\.\-_]+$/D";
	return preg_match($pattern, $pkgname);
}

/* Remove pkg_prefix or flavor_prefix from package name if it's present */
function pkg_remove_prefix(&$pkg_name) {
	$pres = [g_get('pkg_prefix')];
	if (!is_null(g_get('flavor_prefix'))) {
		$pres[] = g_get('flavor_prefix');
	}
	foreach ( $pres as $pre) {
		if (str_starts_with($pkg_name, $pre)) {
			$pkg_name = substr($pkg_name, strlen($pre));
			break;
		}
	}
}

/* Execute pkg update when it's necessary */
function pkg_update($force = false) {
	global $g;

	return pkg_call("update" . ($force ? " -f" : ""));
}

/* return an array with necessary environment vars for pkg */
function pkg_env($extra_env = array()) {
	global $g;

	$user_agent = g_get('product_label') . '/' . g_get('product_version');

	$pkg_env_vars = array(
		"LANG" => "C",
		"HTTP_USER_AGENT" => $user_agent,
		"ASSUME_ALWAYS_YES" => "true",
		"FETCH_TIMEOUT" => 5,
		"FETCH_RETRY" => 2,
		/*
		 * Only the FreeSense repositories: pkg.conf also lets the shell read the
		 * custom repositories (Package Manager > Repositories), which the
		 * WebUI asks for explicitly when it works with them.
		 */
		"REPOS_DIR" => "/etc/pkg/,/usr/local/etc/pkg/repos/"
	);

	$http_proxy = config_get_path('system/proxyurl');
	$http_proxyport = config_get_path('system/proxyport');
	if (!empty($http_proxy)) {
		if (!empty($http_proxyport)) {
			$http_proxy .= ':' . $http_proxyport;
		}
		$pkg_env_vars['HTTP_PROXY'] = $http_proxy;

		$proxyuser = config_get_path('system/proxyuser');
		$proxypass = config_get_path('system/proxypass');
		if (!empty($proxyuser) && !empty($proxypass)) {
			$pkg_env_vars['HTTP_PROXY_AUTH'] = $proxyuser . ":" . $proxypass;
		}
	}

#	if (config_path_enabled('system','use_mfs_tmpvar') &&
#	    !file_exists("/conf/ram_disks_failed")) {
#		$pkg_env_vars['PKG_DBDIR'] = '/root/var/db/pkg';
#		$pkg_env_vars['PKG_CACHEDIR'] = '/root/var/cache/pkg';
#	}

	foreach ($extra_env as $key => $value) {
		$pkg_env_vars[$key] = $value;
	}

	return $pkg_env_vars;
}

/*
 * Drain a child's stdout/stderr without stream_select(). PHP's select() is
 * limited by FD_SETSIZE (1024 on FreeBSD); pkg/repoc pipes can receive fds
 * above that on busy hardware. Non-blocking reads have no such limit.
 */
function pkg_drain_pipes($process, $stdout_pipe, $stderr_pipe,
    $timeout_seconds = null, $on_stdout = null) {
	stream_set_blocking($stdout_pipe, false);
	stream_set_blocking($stderr_pipe, false);

	$stdout = '';
	$stderr = '';
	$deadline = ($timeout_seconds === null) ? null :
	    (microtime(true) + $timeout_seconds);

	while (true) {
		$out = stream_get_contents($stdout_pipe);
		if ($out !== false && $out !== '') {
			$stdout .= $out;
			if ($on_stdout !== null) {
				$on_stdout($out);
			}
		}
		$err = stream_get_contents($stderr_pipe);
		if ($err !== false && $err !== '') {
			$stderr .= $err;
		}

		$status = proc_get_status($process);
		if (!$status['running']) {
			$out = stream_get_contents($stdout_pipe);
			if ($out !== false && $out !== '') {
				$stdout .= $out;
				if ($on_stdout !== null) {
					$on_stdout($out);
				}
			}
			$err = stream_get_contents($stderr_pipe);
			if ($err !== false && $err !== '') {
				$stderr .= $err;
			}
			break;
		}

		if ($deadline !== null && microtime(true) >= $deadline) {
			return array(
				'timed_out' => true,
				'status' => $status,
				'stdout' => $stdout,
				'stderr' => $stderr,
			);
		}

		usleep(20000);
	}

	return array(
		'timed_out' => false,
		'status' => $status,
		'stdout' => $stdout,
		'stderr' => $stderr,
	);
}

/* Execute a pkg call */
function pkg_call($params, $mute = false, $extra_env = array()) {
	if (empty($params)) {
		return false;
	}

	$descriptorspec = array(
		1 => array("pipe", "w"), /* stdout */
		2 => array("pipe", "w")	 /* stderr */
	);

	pkg_debug("pkg_call(): {$params}\n");
	$process = proc_open("/usr/local/sbin/pkg-static {$params}",
	    $descriptorspec, $pipes, '/', pkg_env($extra_env));

	if (!is_resource($process)) {
		return false;
	}

	$drained = pkg_drain_pipes($process, $pipes[1], $pipes[2], null,
	    function($content) use ($mute) {
		if (!$mute) {
			update_status($content);
		}
		flush();
	});
	$error_log = $drained['stderr'];
	$status = $drained['status'];

	fclose($pipes[1]);
	fclose($pipes[2]);
	proc_close($process);


	$rc = $status['exitcode'];

	pkg_debug("pkg_call(): rc = {$rc}\n");
	if ($rc == 0) {
		return true;
	}

	pkg_debug("pkg_call(): error_log\n{$error_log}\n");
	if (!$mute) {
		update_status("\n\n" . sprintf(gettext("ERROR!!! An error " .
		    "occurred on pkg execution (rc = %d) with parameters " .
		    "'%s':"), $rc, $params) . "\n" . $error_log . "\n");
	}

	return false;
}

/* Execute pkg with $params, fill stdout and stderr and return pkg rc */
function pkg_exec($params, &$stdout, &$stderr, $extra_env = array()) {
	if (empty($params)) {
		return -1;
	}

	$descriptorspec = array(
		1 => array("pipe", "w"), /* stdout */
		2 => array("pipe", "w")	 /* stderr */
	);


	pkg_debug("pkg_exec(): {$params}\n");
	$process = proc_open("/usr/local/sbin/pkg-static {$params}",
	    $descriptorspec, $pipes, '/', pkg_env($extra_env));

	if (!is_resource($process)) {
		return -1;
	}

	$stdout = '';
	while (($l = fgets($pipes[1])) !== FALSE) {
		$stdout .= $l;
	}
	fclose($pipes[1]);

	$stderr = '';
	while (($l = fgets($pipes[2])) !== FALSE) {
		$stderr .= $l;
	}
	fclose($pipes[2]);


	return proc_close($process);
}

/* Compare 2 pkg versions and return:
 * '=' - versions are the same
 * '>' - $v1 > $v2
 * '<' - $v1 < $v2
 * '?' - Error
 */
function pkg_version_compare($v1, $v2) {
	if (empty($v1) || empty($v2)) {
		return '?';
	}

	$rc = pkg_exec("version -t '{$v1}' '{$v2}'", $stdout, $stderr);

	if ($rc != 0) {
		return '?';
	}

	return str_replace("\n", "", $stdout);
}

/* Check if package is installed */
function is_pkg_installed($pkg_name) {
	global $g;

	if (empty($pkg_name)) {
		return false;
	}

	return pkg_call("info -e " . $pkg_name, true);
}

/* Install package, $pkg_name should not contain prefix */
function pkg_install($pkg_name, $force = false) {
	global $g;
	$result = false;

	$shortname = $pkg_name;
	pkg_remove_prefix($shortname);

	$pkg_force = "";
	if ($force) {
		$pkg_force = "-f ";
	}

	pkg_debug("Installing package {$shortname}\n");
	if ($force || !is_pkg_installed($pkg_name)) {
		$result = pkg_call("install -y " . $pkg_force . $pkg_name);
		/* Cleanup cache to free disk space */
		pkg_call("clean -y");
	}

	return $result;
}

/* Delete package from FreeBSD, $pkg_name should not contain prefix */
function pkg_delete($pkg_name) {
	global $g;

	$shortname = $pkg_name;
	pkg_remove_prefix($shortname);

	pkg_debug("Removing package {$shortname}\n");
	if (is_pkg_installed($pkg_name)) {
		pkg_call("delete -y " . $pkg_name);
		/* Cleanup unnecessary dependencies */
		pkg_call("autoremove -y");
	}
}

/* Check if package is present in config.xml */
function is_package_installed($package_name) {
	return (get_package_id($package_name) != -1);
}

/* Find package array index */
function get_package_id($package_name) {
	foreach (config_get_path('installedpackages/package', []) as $idx => $pkg) {
		if ($pkg['name'] == $package_name ||
		    get_package_internal_name($pkg) == $package_name) {
			return $idx;
		}
	}

	return -1;
}

/* Return internal_name when it's defined, otherwise, returns name */
function get_package_internal_name($package_data) {
	if (isset($package_data['internal_name']) &&
	    ($package_data['internal_name'] != "")) {
		/* e.g. name is Ipguard-dev, internal name is ipguard */
		return $package_data['internal_name'];
	} else {
		return $package_data['name'];
	}
}

function pkg_parse_json_output($raw) {
	// New format: one JSON array object
	$decoded = json_decode($raw, true);
	if (is_array($decoded) && array_is_list($decoded)) {
		return $decoded;
	}

	// Old format: one JSON object per line (NDJSON)
	return array_filter(array_map(
		fn($line) => json_decode($line, true),
		explode("\n", chop($raw))
	));
}

/*
 * Return presentation data for a package dependency.
 *
 * pkg(8) may omit a dependency version from a repository-restricted search
 * when the dependency is supplied by another configured repository.  The
 * FreeSense platform ABI marker deliberately lives in the System repository,
 * while optional integrations live in the Packages repository.  Resolve the
 * marker from the installed package or System repository so the WebUI does
 * not render a misleading trailing dash.
 */
function pkg_dependency_presentation($dependency) {
	$product_name = g_get('product_name');
	$origin = (string)($dependency['origin'] ?? '');
	$name = basename($origin);
	$version = trim((string)($dependency['version'] ?? ''));
	$url = 'https://freshports.org/' . ltrim($origin, '/');
	$platform_abi_name = "{$product_name}-platform-abi";

	if ($name == $platform_abi_name) {
		static $platform_abi_version;
		static $platform_abi_version_resolved = false;

		if ($version == '' && !$platform_abi_version_resolved) {
			$out = $err = '';
			$platform_abi_version_resolved = true;
			$rc = pkg_exec("query %v {$platform_abi_name}", $out, $err);
			if ($rc != 0 || trim($out) == '') {
				$out = $err = '';
				$rc = pkg_exec(
				    "rquery -U -r {$product_name}-system %v {$platform_abi_name}",
				    $out, $err);
			}
			if ($rc == 0 && trim($out) != '') {
				$platform_abi_version = explode("\n", trim($out))[0];
			}
		}

		if ($version == '' && !empty($platform_abi_version)) {
			$version = $platform_abi_version;
		}
		$url = 'https://docs.freesense.org/packages/installing-packages/';
	}

	$label = $name;
	if ($version != '') {
		$label .= "-{$version}";
	}

	return [
		'name' => $name,
		'version' => $version,
		'label' => $label,
		'url' => $url,
	];
}

// Get information about packages.
function get_pkg_info($pkgs = 'all', $remote_repo_usage_disabled = false,
    $installed_pkgs_only = false) {
	global $g, $input_errors;

	$out = $err = $extra_param = '';
	$rc = 0;

	unset($pkg_filter);

	if (is_array($pkgs)) {
		$pkg_filter = $pkgs;
		$pkgs = g_get('pkg_prefix') . '*';
	} elseif ($pkgs == 'all') {
		$pkgs = g_get('pkg_prefix') . '*';
	}

	$base_packages = (substr($pkgs, 0, strlen(g_get('pkg_prefix'))) !=
	    g_get('pkg_prefix'));

	if ($installed_pkgs_only && !is_pkg_installed($pkgs)) {
		/*
		 * Return early if the caller wants just installed packages
		 * and there are none.  Saves doing any calls that might
		 * access a remote package repo.
		 */
		return array();
	}

	if (!function_exists('is_subsystem_dirty')) {
		require_once("util.inc");
	}

	/* Do not run remote operations if pkg has a lock */
	if (is_subsystem_dirty('pkg')) {
		$remote_repo_usage_disabled = true;
		$lock = false;
	} else {
		$lock = true;
	}

	if ($lock) {
		mark_subsystem_dirty('pkg');
	}

	if ($remote_repo_usage_disabled) {
		$extra_param = "-U ";
	}

	$did_search = false;
	$search_rc = 0;
	$info_rc = 0;
	$search_items = array();
	$info_items = array();

	if ($base_packages) {
		$repo_param = "";
	} else {
		/* Optional integrations are deliberately isolated from the system
		 * update repository. Their versions follow the product major.minor
		 * package train and are updated only through Package Manager. */
		$repo_param = "-r {$g['product_name']}-packages";
	}

	/*
	 * If we want more than just the currently installed packages or
	 * we want up-to-date remote repo info then do a full pkg search
	 */
	if (!$installed_pkgs_only || !$remote_repo_usage_disabled) {
		$did_search = true;
		/* Update the repository access credentials. */
		mwexec("/usr/local/sbin/{$g['product_name']}-repo-setup");
		$search_rc = pkg_exec("search {$repo_param} " .
		    "{$extra_param}-R --raw-format json-compact " .
		    $pkgs, $search_out, $search_err);
		if ($search_rc == 0) {
			$search_items = pkg_parse_json_output($search_out);
		}
	}

	/*
	 * We always should look for local items to detect packages that
	 * were removed from remote repo but are already installed locally
	 *
	 * Take pkg search return code into consideration to fallback to local
	 * information when remote repo is not accessible
	 */
	if (is_pkg_installed($pkgs) || $search_rc != 0) {
		$info_rc = pkg_exec("info -R --raw-format json-compact " .
		    $pkgs, $info_out, $info_err);
		if ($info_rc == 0) {
			$info_items = pkg_parse_json_output($info_out);
		}
	}

	if ($lock) {
		clear_subsystem_dirty('pkg');
	}

	if ($search_rc != 0 && $info_rc != 0) {
		update_status("\n" . gettext(
		    "ERROR: Error trying to get packages list. Aborting...")
		    . "\n");
		update_status($search_err . "\n" . $info_err);
		$input_errors[] = gettext(
		    "ERROR: Error trying to get packages list. Aborting...") .
		    "\n";
		$input_errors[] = $search_err . "\n" . $info_err;
		return array();
	}

	/* It was not possible to search, use local information only */
	if ($search_rc != 0 || !$did_search) {
		$search_items = $info_items;
	} else {
		foreach ($info_items as $pkg_info) {
			if (empty($pkg_info['name'])) {
				continue;
			}

			if (array_search($pkg_info['name'], array_column(
			    $search_items, 'name')) === FALSE) {
				$pkg_info['obsolete'] = true;
				$search_items[] = $pkg_info;
			}
		}
	}

	require_once('package_catalog.inc');
	$result = array();
	foreach ($search_items as $pkg_info) {
		if (empty($pkg_info['name'])) {
			continue;
		}

		if (isset($pkg_filter) && !in_array($pkg_info['name'],
		    $pkg_filter)) {
			continue;
		}

		$pkg_info['shortname'] = $pkg_info['name'];
		pkg_remove_prefix($pkg_info['shortname']);
		$pkg_info['freesense'] = freesense_package_catalog_entry($pkg_info['shortname']);

		/* XXX: Add it to globals.inc? */
		$pkg_info['changeloglink'] =
		    "https://github.com/freesense/FreeBSD-ports/commits/devel/" .
		    $pkg_info['categories'][0] . '/' . $pkg_info['name'];

		$pkg_is_installed = false;

		if (is_pkg_installed($pkg_info['name'])) {
			$rc = pkg_exec("query %R {$pkg_info['name']}", $out,
			    $err);
			if (!$base_packages &&
			    rtrim($out) != g_get('product_name') . '-packages') {
				continue;
			}

			$pkg_info['installed'] = true;
			$pkg_is_installed = true;

			$rc = pkg_exec("query %v {$pkg_info['name']}", $out,
			    $err);

			if ($rc != 0) {
				update_status("\n" . gettext("ERROR: Error " .
				    "trying to get package version. " .
				    "Aborting...") . "\n");
				update_status($err);
				$input_errors[] = gettext("ERROR: Error " .
				    "trying to get package version. " .
				    "Aborting...") . "\n";
				$input_errors[] = $err;
				return array();
			}

			$pkg_info['installed_version'] = str_replace("\n", "",
			    $out);

			/*
			 * We used pkg info to collect pkg data so remote
			 * version is not available. Lets try to collect it
			 * using rquery if possible
			 */
			if ($search_rc != 0 || !$did_search) {
				$rc = pkg_exec(
				    "rquery -U %v {$pkg_info['name']}", $out,
				    $err);

				if ($rc == 0) {
					/*
					 * just consider the first line of output from rquery
					 * ref: https://github.com/freebsd/pkg/issues/2164
					 */
					$pkg_info['version'] = explode("\n", $out)[0];
				}
			}

		} else if (is_package_installed($pkg_info['shortname'])) {
			$pkg_info['broken'] = true;
			$pkg_is_installed = true;
		}

		$pkg_info['desc'] = preg_replace('/\n+WWW:.*$/', '',
		    $pkg_info['desc']);

		if (!$installed_pkgs_only || $pkg_is_installed) {
			$result[] = $pkg_info;
		}
		unset($pkg_info);
	}

	/* Sort result alphabetically */
	usort($result, function($a, $b) {
		return(strcasecmp ($a['name'], $b['name']));
	});

	return $result;
}

/*
 * If binary pkg is installed but post-install tasks were not
 * executed yet, do it now.
 * This scenario can happen when a pkg is pre-installed during
 * build phase, and at this point, cannot find a running system
 * to register itself in config.xml and also execute custom
 * install functions
 */
function register_all_installed_packages(bool $force = false) {
	$pkg_info = get_pkg_info('all', true, true);

	foreach ($pkg_info as $pkg) {
		pkg_remove_prefix($pkg['name']);

		if (!$force && is_package_installed($pkg['name'])) {
			continue;
		}

		update_status(sprintf(gettext(
		    "Running last steps of %s installation.") . "\n",
		    $pkg['name']));
		install_package_xml($pkg['name']);
	}
}

/*
 * resync_all_package_configs() Force packages to setup their configuration
 * and rc.d files.  This function may also print output to the terminal
 * indicating progress.
 */
function resync_all_package_configs($show_message = false) {
	logger(LOG_INFO, localize_text("Resyncing configuration for all packages."));

	if ($show_message == true) {
		echo "Syncing packages:";
	}

	foreach (config_get_path('installedpackages/package', []) as $idx => $package) {
		if (empty($package['name'])) {
			continue;
		}
		if ($show_message == true) {
			echo " " . $package['name'];
		}
		if (!is_platform_booting()) {
			stop_service(get_package_internal_name($package));
		}
		sync_package($package['name']);
		update_status(gettext("Syncing packages...") . "\n");
	}

	if ($show_message == true) {
		echo " done.\n";
	}
}

function uninstall_package($package_name) {
	global $g;

	$internal_name = $package_name;
	$id = get_package_id($package_name);
	if ($id >= 0) {
		$internal_name = get_package_internal_name(
		    config_get_path("installedpackages/package/{$id}"));
		stop_service($internal_name);
	}
	$pkg_name = g_get('pkg_prefix') . $internal_name;

	if (is_pkg_installed($pkg_name)) {
		update_status(gettext("Removing package...") . "\n");
		pkg_delete($pkg_name);
	} else {
		delete_package_xml($package_name);
	}

	update_status(gettext("done.") . "\n");
}

function reinstall_package($package_name) {
	global $g;

	$internal_name = $package_name;
	$id = get_package_id($package_name);
	if ($id >= 0) {
		$internal_name = get_package_internal_name(
			config_get_path("installedpackages/package/{$id}"));
	}
	$pkg_name = g_get('pkg_prefix') . $internal_name;
	pkg_install($pkg_name);
}

/* Run <custom_php_resync_config_command> */
function sync_package($package_name) {
	global $builder_package_install;

	// If this code is being called by pfspkg_installer
	// which the builder system uses then return (ignore).
	if ($builder_package_install) {
		return;
	}

	if (empty(config_get_path('installedpackages/package', []))) {
		return;
	}

	if (($pkg_id = get_package_id($package_name)) == -1) {
		// This package doesn't really exist - exit the function.
		return;
	}

	$package = config_get_path("installedpackages/package/{$pkg_id}");
	if (empty($package)) {
		// No package belongs to the pkg_id passed to this function.
		return;
	}

	if (!file_exists("/usr/local/pkg/" . $package['configurationfile'])) {
		logger(LOG_WARNING, localize_text("The %s package is missing its " .
		    "configuration file and must be reinstalled.",
		    $package['name']));
		delete_package_xml($package['name']);
		return;
	}

	$pkg_config = parse_xml_config_pkg("/usr/local/pkg/" .
	    $package['configurationfile'], "packagegui");
	if (isset($pkg_config['nosync'])) {
		return;
	}

	/* Bring in package include files */
	if (!empty($pkg_config['include_file'])) {
		$include_file = $pkg_config['include_file'];
		if (file_exists($include_file)) {
			require_once($include_file);
		} else {
			logger(LOG_WARNING, localize_text('Reinstalling package %1$s " .
			    "because its include file(%2$s) is missing!',
			    $package['name'], $include_file));
			uninstall_package($package['name']);
			if (reinstall_package($package['name']) != 0) {
				logger(LOG_ERR, localize_text("Reinstalling " .
				    "package %s failed. Take appropriate " .
				    "measures!!!", $package['name']));
				return;
			}
			if (file_exists($include_file)) {
				require_once($include_file);
			} else {
				return;
			}
		}
	}

	if (!empty($pkg_config['custom_php_global_functions'])) {
		eval($pkg_config['custom_php_global_functions']);
	}
	if (!empty($pkg_config['custom_php_resync_config_command'])) {
		eval($pkg_config['custom_php_resync_config_command']);
	}
}

/* Read info.xml installed by package and return an array */
function read_package_config($package_name) {
	global $g;

	$pkg_info_xml = '/usr/local/share/' . g_get('pkg_prefix') . $package_name .
	    '/info.xml';

	if (!file_exists($pkg_info_xml)) {
		return false;
	}

	$pkg_info = parse_xml_config_pkg($pkg_info_xml, 'freesensepkgs');

	/*
	 * Third-party packages (and rebuilt pfSense packages) ship info.xml with
	 * the upstream <pfsensepkgs> root element. Fall back to it so those
	 * packages can still be registered (menus, services, tabs); otherwise the
	 * parse returns empty and the package never appears in the GUI.
	 */
	if (empty($pkg_info) || empty($pkg_info['package'])) {
		$pkg_info = parse_xml_config_pkg($pkg_info_xml, 'pfsensepkgs');
	}

	if (empty($pkg_info)) {
		return false;
	}

	/* it always returns an array with 1 item */
	return $pkg_info['package'][0];
}

/* Read package configurationfile and return an array */
function read_package_configurationfile($package_name) {
	$pkg_config = array();
	$id = get_package_id($package_name);
	$pkg_data = config_get_path("installedpackages/package/{$id}", []);

	if ($id < 0 || empty($pkg_data)) {
		return $pkg_config;
	}

	if (empty($pkg_data['configurationfile'])) {
		return $pkg_config;
	}

	if (!file_exists('/usr/local/pkg/' . $pkg_data['configurationfile'])) {
		return $pkg_config;
	}

	$pkg_config = parse_xml_config_pkg('/usr/local/pkg/' .
	    $pkg_data['configurationfile'], "packagegui");

	return $pkg_config;
}

function get_after_install_info($package_name) {
	$pkg_config = read_package_config($package_name);

	if (isset($pkg_config['after_install_info'])) {
		return $pkg_config['after_install_info'];
	}

	return '';
}

function eval_once($toeval) {
	global $evaled;
	if (!$evaled) {
		$evaled = array();
	}
	$evalmd5 = md5($toeval);
	if (!in_array($evalmd5, $evaled)) {
		@eval($toeval);
		$evaled[] = $evalmd5;
	}
	return;
}

function update_package_generated_metadata($pkg_info, $pkg_config) {
	$package_owner = get_package_internal_name($pkg_info);
	config_set_path('installedpackages/menu',
	    freesense_package_reconcile_generated_entries(
	        config_get_path('installedpackages/menu', []),
	        $pkg_config['menu'] ?? array(), $package_owner,
	        array('name', 'section')));
	config_set_path('installedpackages/service',
	    freesense_package_reconcile_generated_entries(
	        config_get_path('installedpackages/service', []),
	        $pkg_config['service'] ?? array(), $package_owner, array('name')));
}

/* Repair generated menus/services without repeating package install hooks. */
function refresh_package_generated_metadata($package_name) {
	$pkgid = get_package_id($package_name);
	if ($pkgid == -1) {
		return install_package_xml($package_name);
	}
	$pkg_info = config_get_path("installedpackages/package/{$pkgid}", []);
	$configfile = (string)($pkg_info['configurationfile'] ?? '');
	if ($configfile === '' || !file_exists("/usr/local/pkg/{$configfile}")) {
		return false;
	}
	$pkg_config = parse_xml_config_pkg(
	    "/usr/local/pkg/{$configfile}", 'packagegui');
	update_package_generated_metadata($pkg_info, $pkg_config);
	write_config(sprintf(gettext(
	    'Refreshed generated metadata for optional package %s.'),
	    $pkg_info['name'] ?? $package_name));
	return true;
}

/*
 * Note in a package's entry what the firewall needs from it besides info.xml:
 * the function that gives its rules (discover_pkg_rules()) and the paths of
 * its settings. Returns whether the rule function was missing.
 */
function pkg_entry_set_hooks($package_name, array $pkg_config) {
	$pkgid = get_package_id($package_name);
	if ($pkgid == -1) {
		return false;
	}
	$path = "installedpackages/package/{$pkgid}";
	if (!empty($pkg_config['name'])) {
		$restore_config_path = freesense_package_restore_xml_path($pkg_config['name']);
		if ($restore_config_path !== '') {
			config_set_path("{$path}/restore_config_paths", $restore_config_path);
		}
	}
	$hook = $pkg_config['filter_rules_needed'] ?? '';
	if (empty($hook) || (config_get_path("{$path}/filter_rule_function") === $hook)) {
		return false;
	}
	config_set_path("{$path}/filter_rule_function", $hook);
	return true;
}

function install_package_xml($package_name) {
	if (($pkg_info = read_package_config($package_name)) == false) {
		return false;
	}

	pkg_debug(gettext("Beginning package installation.") . "\n");
	logger(LOG_INFO, localize_text('Beginning package installation for %s .',
	    $pkg_info['name']));

	/* add package information to config.xml */
	$pkgid = get_package_id($pkg_info['name']);
	update_status(gettext("Saving updated package information...") . "\n");
	if ($pkgid == -1) {
		$changedesc = sprintf(gettext("Installed %s package."),
		    $pkg_info['name']);
		$to_output = gettext("done.") . "\n";
		config_set_path('installedpackages/package/', $pkg_info);
	} else {
		$pkgs[$pkgid] = $pkg_info;
		$changedesc = sprintf(gettext("Overwrote previous " .
		    "installation of %s."), $pkg_info['name']);
		$to_output = gettext("overwrite!") . "\n";
		config_set_path("installedpackages/package/{$pkgid}", $pkg_info);
	}
	write_config(sprintf(gettext("Intermediate config write during " .
	    "package install for %s."), $pkg_info['name']), false, true);
	update_status($to_output);

	if (($pkgid = get_package_id($package_name)) == -1) {
		update_status(sprintf(gettext('The %1$s package is not ' .
		    'installed.%2$sInstallation aborted.'), $package_name,
		    "\n\n"));

		uninstall_package($package_name);
		write_config($changedesc, false, true);
		logger(LOG_ERR, localize_text("Failed to install package: %s.",
		    $pkg_info['name']));
		update_status(gettext("Failed to install package.") . "\n");
		return false;
	}

	if (!file_exists("/usr/local/pkg/" . $pkg_info['configurationfile'])) {
		pkg_debug("Unable to find config file\n");
		update_status(gettext("Loading package configuration... " .
		    "failed!") .  "\n\n" . gettext("Installation aborted."));
		pkg_debug(gettext("Unable to load package configuration. " .
		    "Installation aborted.") ."\n");

		uninstall_package($package_name);
		write_config($changedesc, false, true);
		logger(LOG_ERR, localize_text("Failed to install package: %s.",
		    $pkg_info['name']));
		update_status(gettext("Failed to install package.") . "\n");
		return false;
	}

	update_status(gettext("Loading package configuration... "));
	$pkg_config = parse_xml_config_pkg("/usr/local/pkg/" .
	    $pkg_info['configurationfile'], "packagegui");
	pkg_entry_set_hooks($package_name, $pkg_config);
	update_status(gettext("done.") . "\n");
	update_status(gettext("Configuring package components...") .
	    "\n");
	/* modify system files */

	/* if a require exists, include it.  this will
	 * show us where an error exists in a package
	 * instead of making us blindly guess
	 */
	$missing_include = false;
	if ($pkg_config['include_file'] <> "") {
		update_status(gettext("Loading package instructions...") .
		    "\n");
		if (file_exists($pkg_config['include_file'])) {
			pkg_debug("require_once('" .
			    $pkg_config['include_file'] . "')\n");
			require_once($pkg_config['include_file']);
		} else {
			pkg_debug("Missing include " .
			    "{$pkg_config['include_file']}\n");
			$missing_include = true;
			update_status(sprintf(gettext("Include %s is missing!"),
			    basename($pkg_config['include_file'])) . "\n");

			uninstall_package($package_name);
			write_config($changedesc, false, true);
			logger(LOG_ERR, localize_text(
			    "Failed to install package: %s.",
			    $pkg_info['name']));
			update_status(gettext("Failed to install package.") .
			    "\n");
			return false;
		}
	}

	/* custom commands */
	update_status(gettext("Custom commands...") . "\n");
	if ($missing_include == false) {
		if ($pkg_config['custom_php_global_functions'] <> "") {
			update_status(gettext(
			    "Executing custom_php_global_functions()..."));
			eval_once($pkg_config['custom_php_global_functions']);
			update_status(gettext("done.") . "\n");
		}
		if ($pkg_config['custom_php_install_command']) {
			update_status(gettext(
			    "Executing custom_php_install_command()..."));
			eval_once($pkg_config['custom_php_install_command']);
			update_status(gettext("done.") . "\n");
		}
		if ($pkg_config['custom_php_resync_config_command'] <> "") {
			update_status(gettext(
			    "Executing custom_php_resync_config_command()..."));
			eval_once(
			    $pkg_config['custom_php_resync_config_command']);
			update_status(gettext("done.") . "\n");
		}
	}
	/*
	 * The package's own commands may have read the configuration again, which
	 * drops what was only set in memory above: without its filter_rule_function
	 * the firewall never asks the package for its rules.
	 */
	$pkgid = get_package_id($package_name);
	$rules_hook_lost = pkg_entry_set_hooks($package_name, $pkg_config);
	/* sidebar items */
	update_package_generated_metadata($pkg_info, $pkg_config);
	if (is_array($pkg_config['menu'])) {
		update_status(gettext("Menu items... "));
		update_status(gettext("done.") . "\n");
	}
	if (is_array($pkg_config['service'])) {
		update_status(gettext("Services... "));
		update_status(gettext("done.") . "\n");
	}
	if (is_array($pkg_config['tabs'])) {
		config_set_path("installedpackages/package/{$pkgid}/tabs",$pkg_config['tabs']);
	}
	/* plugins */
	if (isset($pkg_config['include_file'])) {
		config_set_path("installedpackages/package/{$pkgid}/include_file", $pkg_config['include_file']);
	}
	if (is_array($pkg_config['plugins'])) {
		config_set_path("installedpackages/package/{$pkgid}/plugins", $pkg_config['plugins']);
	}
	if (!empty($pkg_config['ramdisk_dir_names']) && is_string($pkg_config['ramdisk_dir_names'])) {
		config_set_path("installedpackages/package/{$pkgid}/ramdisk_dir_names", $pkg_config['ramdisk_dir_names']);
	}

	update_status(gettext("Writing configuration... "));
	write_config($changedesc);
	/* rules built meanwhile are missing this package's */
	if ($rules_hook_lost && function_exists('filter_configure')) {
		filter_configure();
	}
	logger(LOG_INFO, localize_text("Successfully installed package: %s.",
	    $pkg_info['name']));
	update_status(gettext("done.") . "\n");
	if ($pkg_info['after_install_info']) {
		update_status($pkg_info['after_install_info']);
	}

	/* set up package logging streams */
	if ($pkg_info['logging']) {
		system_syslogd_start(true);
	}

	return true;
}

function delete_package_xml($package_name, $when = "post-deinstall") {
	global $g;


	$pkgid = get_package_id($package_name);
	if ($pkgid == -1) {
		update_status(sprintf(gettext('The %1$s package is not ' .
		    'installed.%2$sDeletion aborted.'), $package_name, "\n\n"));
		ob_flush();
		sleep(1);
		return;
	}
	pkg_debug(sprintf(gettext("Removing %s package... "), $package_name));
	update_status(sprintf(gettext("Removing %s components..."),
	    $package_name) . "\n");
	/* parse package configuration */
	$pkg_info = config_get_path("installedpackages/package/{$pkgid}",[]);
	$services = config_get_path('installedpackages/service', []);
	$package_owner = get_package_internal_name($pkg_info);

	/*
	 * Current metadata records its owner, so it can be removed even when the
	 * package configuration file disappeared. Legacy ownerless entries still
	 * use the XML matching path below when that file is available.
	 */
	$menus = config_get_path('installedpackages/menu', []);
	foreach ($menus as $key => $menu) {
		if (freesense_package_generated_entry_owner(
		    $menu['package'] ?? '') === $package_owner) {
			unset($menus[$key]);
		}
	}
	config_set_path('installedpackages/menu', array_values($menus));
	foreach ($services as $key => $service) {
		if (freesense_package_generated_entry_owner(
		    $service['package'] ?? '') === $package_owner) {
			/* Stop it while its entry still exists: stop_service() looks the
			 * service up in the config, so removed packages kept running. */
			if (!is_platform_booting() && !empty($service['name'])) {
				stop_service($service['name']);
			}
			config_del_path("installedpackages/service/{$key}");
		}
	}
	if (file_exists("/usr/local/pkg/" . $pkg_info['configurationfile'])) {
		$pkg_config = parse_xml_config_pkg("/usr/local/pkg/" .
		    $pkg_info['configurationfile'], "packagegui");
		/* remove menu items */
		if (is_array($pkg_config['menu'])) {
			$menus = config_get_path('installedpackages/menu', []);
			update_status(gettext("Menu items... "));
			foreach ($pkg_config['menu'] as $menu) {
				foreach ($menus as $key => $amenu) {
					if ((trim($amenu['name']) == trim($menu['name'])) &&
					    ($amenu['section'] == $menu['section'])) {
						unset($menus[$key]);
						break;
					}
				}
			}
			config_set_path('installedpackages/menu', $menus);
			update_status(gettext("done.") . "\n");
		}
		/* remove services */
		if (is_array($pkg_config['service']) && is_array($services)) {
			update_status(gettext("Services... "));
			foreach ($pkg_config['service'] as $service) {
				if (empty($service)) {
					continue;
				}
				foreach ($services as $key => $instservice) {
					if (empty($instservice) ||
					    ($instservice['name'] !=
					    $service['name'])) {
						continue;
					}
					if (!is_platform_booting()) {
						stop_service($service['name']);
					}
					if ($service['rcfile']) {
						if (empty($service['prefix'])) {
							$prefix = RCFILEPREFIX;
						} else {
							$prefix =
							    $service['prefix'];
						}
						unlink_if_exists($prefix .
						    $service['rcfile']);
					}
					config_del_path("installedpackages/service/{$key}");
				}
			}
			update_status(gettext("done.") . "\n");
		}
		/*
		 * XXX: Otherwise inclusion of config.inc again invalidates
		 *      actions taken.
		 *	Same is done during installation.
		 */
		write_config(sprintf(gettext("Intermediate config write " .
		    "during package removal for %s."), $package_name), false, true);

		/*
		 * If a require exists, include it. this will
		 * show us where an error exists in a package
		 * instead of making us blindly guess
		 */
		$missing_include = false;
		if ($pkg_config['include_file'] <> "") {
			update_status(gettext("Loading package instructions...")
			    . "\n");
			if (file_exists($pkg_config['include_file'])) {
				pkg_debug("require_once(\"" .
				    "{$pkg_config['include_file']}\")\n");
				require_once($pkg_config['include_file']);
			} else {
				pkg_debug("Missing include " .
				    $pkg_config['include_file'] . "\n");
				$missing_include = true;
				update_status(sprintf(gettext("Include file " .
				    "%s could not be found for inclusion."),
				    basename($pkg_config['include_file'])) .
				    "\n");
			}
		}
		/*
		 * NOTE: It is not possible to handle parse errors on eval.
		 * So we prevent it from being run at all to not interrupt all
		 * the other code.
		 */
		if ($when == "deinstall" && $missing_include == false) {
			/*
			 * evaluate this package's global functions and pre
			 * deinstall commands
			 */
			if ($pkg_config['custom_php_global_functions'] <> "") {
				eval_once($pkg_config['custom_php_global_functions']);
			}
			if ($pkg_config['custom_php_pre_deinstall_command'] <> "") {
				eval_once($pkg_config['custom_php_pre_deinstall_command']);
			}
		}
		/* deinstall commands */
		if ($when == "deinstall" &&
		    $pkg_config['custom_php_deinstall_command'] <> "") {
			update_status(gettext("Deinstall commands... "));
			if ($missing_include == false) {
				eval_once($pkg_config['custom_php_deinstall_command']);
				update_status(gettext("done.") . "\n");
			} else {
				update_status("\n". gettext("Not executing " .
				    "custom deinstall hook because an " .
				    "include is missing.") . "\n");
			}
		}
	}
	/* syslog */
	$need_syslog_restart = false;
	if (is_array($pkg_info['logging']) && !empty($pkg_info['logging']['logfilename'])) {
		update_status(gettext("Syslog entries... "));
		/* remove package-related syslog configuration but retain log data,
		 * see upstream issue 11846 */
		@unlink_if_exists("{$g['varetc_path']}/syslog.d/" . basename($pkg_info['logging']['logfilename']) . ".conf");
		update_status("done.\n");
		$need_syslog_restart = true;
	}

	if ($when == "post-deinstall") {
		/* remove config.xml entries */
		update_status(gettext("Configuration... "));
		config_del_path("installedpackages/package/{$pkgid}");
		update_status(gettext("done.") . "\n");
		write_config(sprintf(gettext("Removed %s package."),
		    $package_name));
		/*
		 * remove package entry from /etc/syslog.conf if needed
		 * this must be done after removing the entries from config.xml
		 */
		if ($need_syslog_restart) {
			system_syslogd_start(true);
		}
	}
}

/*
 * Used during upgrade process or restore backup process, verify all
 * packages installed in config.xml and install pkg accordingly
 */
function package_reinstall_all() {
	global $g;

	$pkgs = config_get_path('installedpackages/package');
	$pending_restore = freesense_package_restore_read_json(
	    freesense_package_restore_pending_path());
	if ($pkgs === null && empty($pending_restore['packages'])) {
		return true;
	}

	/*
	 * Configure default pkg repo for current version instead of
	 * using it from backup, that could be older
	 */
	$default_repo = pkg_get_default_repo();
	$current_repo_path = "";
	if (!empty(config_get_path('system/pkg_repo_conf_path'))) {
		$current_repo_path = config_get_path('system/pkg_repo_conf_path');
	}

	if (($current_repo_path != $default_repo['path']) && ($current_repo_path != $default_repo['name'])) {
		config_set_path('system/pkg_repo_conf_path', $default_repo['name']);
		write_config( "Configured default pkg repo after restore");
		pkg_switch_repo();
	}

	/* wait for internet connection */
	logger(LOG_NOTICE, localize_text("Waiting for Internet connection to update pkg " .
	    "metadata and finish package reinstallation"));
	$ntries = 3;
	while ($ntries > 0) {
		if (pkg_update(true)) {
			break;
		}
		sleep(1);
		$ntries--;
	}

	if ($ntries == 0) {
		return false;
	}

	if (!empty($pending_restore['packages'])) {
		require_once('config_import_pkgmap.inc');
		$catalog = freesense_import_pkg_catalog();
		if ($catalog === null) {
			return false;
		}

		$remaining = array();
		$quarantine = array();
		foreach ($pending_restore['packages'] as $package) {
			$target = (string)($package['target'] ??
			    $package['internal_name'] ?? '');
			$state = freesense_package_restore_catalog_lookup($target, $catalog);
			if ($state['status'] === 'missing') {
				$package['status'] = 'missing';
				$package['reason'] = 'missing';
				$quarantine[] = $package;
				continue;
			}

			$target = $state['target'];
			$pkg_name = g_get('pkg_prefix') . $target;
			if (!pkg_install($pkg_name, true) && !is_pkg_installed($pkg_name)) {
				$package['status'] = 'install-failed';
				$remaining[] = $package;
				continue;
			}
			/*
			 * Package post-install normally registers its XML through
			 * rc.packages. Fall back only when that hook could not run (for
			 * example, early boot before php-fpm is available).
			 */
			if (!is_package_installed($target) &&
			    !install_package_xml($target)) {
				$package['status'] = 'registration-failed';
				$remaining[] = $package;
				continue;
			}

			freesense_package_restore_merge_settings($package['settings'] ?? array());
			write_config(sprintf(gettext(
			    'Restored settings for optional package %s after successful installation.'),
			    $target));
			sync_package($target);
		}

		if (!empty($quarantine) &&
		    freesense_package_restore_quarantine(
		        $quarantine, 'package-reconciliation') === false) {
			return false;
		}
		if (!freesense_package_restore_update_pending(
		    $pending_restore, $remaining)) {
			return false;
		}
		return empty($remaining);
	}

	if (!empty($pkgs)) {
		$pkg_info = get_pkg_info();
	}

	foreach ($pkgs as $package) {
		$found = false;
		$package_target = '';
		foreach ($pkg_info as $pkg) {
			pkg_remove_prefix($pkg['name']);
			if ($pkg['name'] == $package['internal_name']) {
				$package_target = $package['internal_name'];
				pkg_install(g_get('pkg_prefix') . $package_target, true);
				$found = true;
			} elseif ($pkg['name'] == $package['name']) {
				/* some packages use 'name' as the package name,
				 * see upstream issue 12766 */
				$package_target = $package['name'];
				pkg_install(g_get('pkg_prefix') . $package_target, true);
				$found = true;
			}
			if ($found) {
				if (!refresh_package_generated_metadata($package_target)) {
					return false;
				}
				break;
			}
		}

		if (!$found) {
			if (!function_exists("file_notice")) {
				require_once("notices.inc");
			}

			/* Name of the package that cannot be found. If it has
			 * an internal name, include that as well. */
			$pkgname = $package['name'];
			if (!empty($package['internal_name'])) {
				$pkgname .= " ({$package['internal_name']})";
			}
			file_notice(gettext("Package reinstall"),
			    sprintf(gettext("Package %s does not exist in " .
			    "current %s version and it has been removed."),
			    $pkgname, g_get('product_label')));
			uninstall_package($package['name']);
		}
	}

	/*
	 * Verify remaining binary packages not present in current config
	 * during backup restore and remove them
	 */
	$installed_packages = get_pkg_info('all', true, true);
	foreach ($installed_packages as $package) {
		$shortname = $package['name'];
		pkg_remove_prefix($shortname);
		if (get_package_id($shortname) != -1) {
			continue;
		}
		pkg_delete($package['name']);
	}

	return true;
}

function stop_packages() {
	require_once("config.inc");
	require_once("functions.inc");
	require_once("filter.inc");
	require_once("shaper.inc");
	require_once("captiveportal.inc");
	require_once("pkg-utils.inc");
	require_once("freesense-utils.inc");
	require_once("service-utils.inc");

	logger(LOG_INFO, localize_text("Stopping all packages."));

	$rcfiles = glob(RCFILEPREFIX . "*.sh");
	if (!$rcfiles) {
		$rcfiles = array();
	} else {
		$rcfiles = array_flip($rcfiles);
		if (!$rcfiles) {
			$rcfiles = array();
		}
	}

	foreach (config_get_path('installedpackages/package', []) as $package) {
		$internal_name = get_package_internal_name($package);
		if (is_service_running($internal_name)) {
			echo " Stopping package {$package['name']}...";
			stop_service($internal_name);
			echo "done.\n";
			unset($rcfiles[RCFILEPREFIX . strtolower($internal_name) . ".sh"]);
		}
	}

	foreach ($rcfiles as $rcfile => $number) {
		$shell = @popen("/bin/sh", "w");
		if ($shell) {
			echo " Stopping {$rcfile}...";
			if (!@fwrite($shell,
			    "{$rcfile} stop >>/tmp/bootup_messages 2>&1")) {
				if ($shell) {
					pclose($shell);
				}
				$shell = @popen("/bin/sh", "w");
			}
			echo "done.\n";
			pclose($shell);
		}
	}
}

/* Identify which meta package is installed */
function get_meta_pkg_name() {
	$product_name = g_get('product_name');
	foreach (g_get('alternativemetaports') as $suffix) {
		if (is_pkg_installed("{$product_name}-{$suffix}")) {
			return "{$product_name}-{$suffix}";
		}
	}
	if (is_pkg_installed($product_name)) {
		return $product_name;
	}
	return false;
}

function get_core_pkg_names() {
	$product_name = g_get('product_name');

	// This query mirrors FreeSense-upgrade logic.
	$rc = pkg_exec("query -e \"%n ~ {$product_name}-kernel-* || %n ~ {$product_name}-base*\" %n", $stdout, $stderr);
	if ($rc != 0) {
		return false;
	}
	// Clean up the output.
	$stdout = implode(' ', array_filter(explode(PHP_EOL, $stdout)));

	return $stdout;
}

/* Identify which package has the product dependencies */
function get_dep_pkg_name() {
	$name = get_meta_pkg_name();

	if ($name == false) {
		return false;
	}

	// The dependencies have been moved to another package.
	if ($name == g_get('product_name')) {
		$name .= '-system';
	}

	return $name;
}

/* Identify which base package is installed */
function get_base_pkg_name() {
	global $g;

	/* XXX: Use pkg annotation */
	if (is_pkg_installed(g_get('product_name') . '-base-' . g_get('product_name'))) {
		return g_get('product_name') . '-base-' . g_get('product_name');
	} else if (is_pkg_installed(g_get('product_name') . '-base')) {
		return g_get('product_name') . '-base';
	}
	return false;
}

/*
 * A system package version as the WebUI shows it. The build appends the
 * publication generation to the release ("1.1.2_9" or "1.1.2.9"); people
 * only need the release ("1.1.2"). When $other has the same release but a
 * different generation (two Development builds), the generation is kept as
 * "(build N)" so the two stay distinguishable. Anything else is returned as is.
 */
function pkg_version_display($version, $other = '') {
	$version = (string)$version;
	if (!preg_match('/^(\d+\.\d+\.\d+)[._](\d+)$/D', $version, $m)) {
		return $version;
	}
	if (preg_match('/^(\d+\.\d+\.\d+)[._](\d+)$/D', (string)$other, $o) &&
	    $o[1] === $m[1] && $o[2] !== $m[2]) {
		return sprintf(gettext('%1$s (build %2$s)'), $m[1], $m[2]);
	}
	return $m[1];
}

/*
 * A package version as the package lists show it: without the port revision
 * ("_N") and epoch (",N"), like the system version ("1.1_8" shows as "1.1").
 * When $other differs from it only in that revision, the revision is shown:
 * "1.0.0 (build 7)". The full version stays in the tooltip.
 */
function pkg_package_version_display($version, $other = '') {
	$version = (string)$version;
	$re = '/^(.+?)(?:_(\d+))?(?:,\d+)?$/D';
	if (!preg_match($re, $version, $m)) {
		return $version;
	}
	if ((($m[2] ?? '') !== '') && preg_match($re, (string)$other, $o) && ($o[1] === $m[1]) && (($o[2] ?? '') !== $m[2])) {
		return sprintf(gettext('%1$s (build %2$s)'), $m[1], $m[2]);
	}
	return $m[1];
}

/* Verify if system needs updating from selected repo or upgrading from available repos (meta package or base) */
function get_system_pkg_version($use_cache = true, $updates_only = true) {
	$result = ['pkg_use_cache' => $use_cache];

	if (!get_dnsavailable()) {
		$result['pkg_version_error'] = "DNS servers not available";
		return $result;
	}

	// Check the cache; FreeSense-upgrade returns 2 when there's a new version.
	$cache_file = g_get('version_cache_file');
	$rc_file = $cache_file . '.rc';
	$product_name = g_get('product_name');
	$rc = "";
	if ($use_cache && file_exists($rc_file) &&
	    (time()-filemtime($rc_file) < g_get('version_cache_refresh'))) {
		$rc = chop(@file_get_contents($rc_file));
	}

	if ($rc == "2") {
		// A new version was previously detected, no need to check again.
		$output = @file_get_contents($cache_file);
	} else if ($rc != "0") {
		// Check for new versions and update the cache.
		// "-c" (updates) checks active repo
		// "-C" (upgrades) checks alternative repos.
		$output = exec(
			"/usr/local/sbin/{$product_name}-upgrade ".
		    ($updates_only?'-c':'-C'),
			$_gc, $rc
		);
		if (($rc != 0) && ($rc != 2)) {
			if ($rc == 75) {
				$result['pkg_busy'] = "1";
			}
			$result['pkg_version_error'] = "{$product_name}-upgrade error: {$rc}";
			return $result;
		}

		// Update the cache on success.
		@file_put_contents($cache_file, $output);
		@file_put_contents($rc_file, $rc);
	}
	if (strval($rc) == "2") {
		// Get the new version.
		$new_version = explode(' ', $output)[0];
	}

	$installed_packages = '';
	if (isset($new_version)) {
		// Check additional packages to mirror FreeSense-upgrade's logic.
		$installed_packages = implode(' ', array_filter([
			get_core_pkg_names() ?: '',
			get_meta_pkg_name() ?: ''
		]));
	} else {
		// No need to check additional packages, just get the meta package version.
		$installed_packages = get_meta_pkg_name();
	}
	if (empty($installed_packages)) {
		$result['pkg_version_error'] = "no meta or core packages found";
		return $result;
	}

	// Get the greatest version between packages.
	$installed_version = null;
	foreach (get_pkg_info($installed_packages, true, true) as $item) {
		if (!isset($item['installed_version'])) {
			continue;
		} elseif (!isset($installed_version)) {
			$installed_version = $item['installed_version'];
		}
		$installed_version = match (pkg_version_compare($installed_version, $item['installed_version'])) {
			'<' => $item['installed_version'],
			default => $installed_version,
		};
	}
	if (!isset($installed_version)) {
		$result['pkg_version_error'] = "could not determine system version";
		return $result;
	}

	// Only return version info on success.
	$result = [
		'version' => $new_version ?: $installed_version,
		'installed_version' => $installed_version,
	];
	/*
	 * FreeSense-upgrade is authoritative here: exit code 2 means its full
	 * System package-set check found an update.  Do not override that result
	 * by comparing the display versions.  pkgbase and ports packages can
	 * encode the same build generation differently (for example .49 versus
	 * _55), and pkg version ordering across those forms can incorrectly make
	 * the installed System appear newer.
	 */
	$result['pkg_version_compare'] = isset($new_version) ? '<' :
	    pkg_version_compare($result['installed_version'], $result['version']);

	return $result;
}

/* Return the numeric release triplet from values such as 1.1.0-DEVELOPMENT or 1.2.0-RC1. */
function pkg_release_version_parts($version) {
	if (!is_string($version) ||
	    !preg_match('/^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(?:RELEASE|DEVELOPMENT|RC[1-9][0-9]*))?$/D',
	    trim($version), $parts)) {
		return false;
	}

	return array((int)$parts[1], (int)$parts[2], (int)$parts[3]);
}

/* A booted release may move only forward; reinstalling 1.0 makes 1.0 valid again. */
function pkg_repo_version_is_selectable($repo_version, $installed_version = null) {
	if ($installed_version === null) {
		$installed_version = @file_get_contents('/etc/version');
	}
	$repo = pkg_release_version_parts($repo_version);
	$installed = pkg_release_version_parts($installed_version);
	if ($repo === false || $installed === false) {
		return false;
	}

	return $repo >= $installed;
}

/* List available repos */
function pkg_list_repos() {
	global $g;

	$repo_base = "{$g['pkg_repos_path']}/{$g['product_name']}-repo";
	$result = array();
	$name_files = glob("{$repo_base}-*.name");
	foreach ($name_files as $name_file) {
		$repo_name = file_get_contents($name_file);
		if ($repo_name == false || strlen($repo_name) <= 1) {
			continue;
		}
		$old = 0;
		$new = 0;
		$repo_name_base = "{$repo_base}-{$repo_name}";
		if (file_exists("{$repo_name_base}.conf")) {
			$old = 1;
		} else {
			if (sscanf($name_file,
			    "{$repo_base}-%x.name", $repo_id) != 1) {
				continue;
			}
			if ($repo_id < 0 || $repo_id > 0xffff) {
				continue;
			}
			$repo_name_base = sprintf("%s-%04x",
			    $repo_base, $repo_id);
			if (file_exists("{$repo_name_base}.conf")) {
				$new = 1;
			}
		}
		if ($old == 0 && $new == 0) {
			continue;
		}
		$descr_file = "{$repo_name_base}.descr";
		if (file_exists($descr_file)) {
			$descr = file_get_contents($descr_file);
			if ($descr == false) {
				$descr = 'Unknown';
			}
		} else {
			$descr = 'Unknown';
		}
		$entry = array(
		    'name' => $repo_name,
		    'path' => "{$repo_name_base}.conf",
		    'descr' => $descr
		);
		$version_file = "{$repo_name_base}.version";
		if (!file_exists($version_file)) {
			continue;
		}
		$repo_version = trim((string)file_get_contents($version_file));
		if (!pkg_repo_version_is_selectable($repo_version)) {
			continue;
		}
		$entry['version'] = $repo_version;
		if ($new == 1) {
			$entry['id'] = $repo_id;
		}
		if (file_exists("{$repo_name_base}.default")) {
			$entry['default'] = true;
		}
		$result[] = $entry;
	}

	return $result;
}

function pkg_get_default_repo() {
	$repos = pkg_list_repos();

	foreach ($repos as $repo) {
		if (isset($repo['default'])) {
			return $repo;
		}
	}

	/* No default found, return the first one */
	return ($repos[0]);
}

/* List available repos on a format to be used by selectors */
function pkg_build_repo_list() {
	$repos = pkg_list_repos();
	$list = array();

	foreach ($repos as $repo) {
		$list[$repo['name']] = $repo['descr'];
	}

	return($list);
}

/* Find repo by path */
function pkg_get_repo_name($path) {
	$repos = pkg_list_repos();

	$default = $repos[0]['name'];
	foreach ($repos as $repo) {
		if (in_array($path, [$repo['path'], $repo['name']])) {
			return $repo['name'];
		}
		if (isset($repo['default'])) {
			$default = $repo['name'];
		}
	}

	/* Default */
	return $default;
}

/* Find the current or default package help file. */
function pkg_get_repo_help() {
	/* Get the current or the default repo name. */
	$saved_repo = pkg_get_repo_name(config_get_path('system/pkg_repo_conf_path'));

	$repos = pkg_list_repos();
	foreach ($repos as $repo) {
		if ($saved_repo == $repo['name']) {
			$repo_conf_path = $repo['path'];
			break;
		}
		if (isset($repo['default'])) {
			$repo_conf_path = $repo['path'];
		} elseif (!isset($repo_conf_path)) {
			$repo_conf_path = $repo['path'];
		}
	}

	if (!empty($repo_conf_path)) {
		$repo_ext_pos = strrpos($repo_conf_path, '.conf'); 
		if (($repo_ext_pos !== false) && (substr($repo_conf_path, $repo_ext_pos) == '.conf')) {
			$repo_help_path = substr($repo_conf_path, 0, $repo_ext_pos);
			if (!empty($repo_help_path)) {
				return "{$repo_help_path}.help";
			}
		}
	}

	/* Default */
	return '';
}

/* Switch between stable and devel repos */
function pkg_switch_repo() {
	global $g;

	safe_mkdir("/usr/local/etc/pkg/repos");
	/* Do not fetch new settings, only setup the repo pkg.conf. */
	mwexec("/usr/local/sbin/{$g['product_name']}-repo-setup -U");

	/* Update FreeSense_version cache */
	mwexec_bg("/etc/rc.update_pkg_metadata now");
	return;
}

/*
 * Update the repository settings.
 */
function update_repos() {
	$product_name = g_get('product_name');
	$pipes = [];
	$dspec = [
		1 => ['pipe', 'w'], /* stdout */
		2 => ['pipe', 'w']  /* stderr */
	];
	$rc = -1;
	/* Default error message for failure cases. */
	$fail_error = [
		"error" => 1,
		"messages" => [gettext('Could not connect to FreeSense servers. Please try again later.')]
	];

	/* Execute repoc with a full pkg style environment, including proxy
	 * configuration, but without pkg's REPOS_DIR and FETCH_TIMEOUT: repoc
	 * 1.0.0_6 and older read the same names and then lose the selected
	 * update channel. */
	$repoc_env = pkg_env();
	unset($repoc_env['REPOS_DIR'], $repoc_env['FETCH_TIMEOUT']);
	/* The configured channel (a name, or its .conf path) wins over repoc's marker from an earlier run. */
	$selected_channel = basename((string)config_get_path('system/pkg_repo_conf_path', ''), '.conf');
	$selected_channel = preg_replace('/^' . preg_quote($product_name, '/') . '-repo-/', '', $selected_channel);
	if (preg_match('/^[a-z0-9][a-z0-9.-]*$/D', $selected_channel)) {
		$repoc_env['FREESENSE_SELECTED_CHANNEL'] = $selected_channel;
	}
	$process = proc_open(sprintf('/usr/local/sbin/%s-repoc -N', $product_name),
	    $dspec, $pipes, '/', $repoc_env);

	/* Process failed to start */
	if (!is_resource($process)) {
		return $fail_error;
	}

	$drained = pkg_drain_pipes($process, $pipes[1], $pipes[2], 5);
	$stdout = $drained['stdout'];
	$stderr = $drained['stderr'];
	fclose($pipes[1]);
	fclose($pipes[2]);
	if ($drained['timed_out']) {
		proc_terminate($process);
		$result = $fail_error;
		goto error;
	}

	/* Get return code */
	$result = [
		"error" => proc_close($process),
		"messages" => []
	];

	/* Change stdout to be an array of lines */
	$stdout = explode("\n", trim($stdout));

	if ((count($stdout) > 1) &&
	    ($stdout[0] === 'Messages:')) {
		/* Copy over message content from the output. */
		$result['messages'] = array_merge($result['messages'], array_slice($stdout, 1));
	} elseif (!empty($stderr)) {
		$result['messages'][] = $stderr;
	}

error:
	if (is_resource($process)) {
		proc_close($process);
	}

	return $result;
}

/*
 * What is new on a Development system. The download document only changes with
 * image releases, so Development systems read a log that is written on every
 * build: https://pkg.freesense.org/v1/releases/devel.notes.json
 * (freesense.release-notes-log/v1, one entry per build, newest first).
 */
define('PKG_NOTES_LOG_SCHEMA', 'freesense.release-notes-log/v1');
define('PKG_NOTES_LOG_URL', 'https://pkg.freesense.org/v1/releases/devel.notes.json');

/* The build generation in a FreeSense package version: its last long number (1.2.0.a.20261114.1340.1794665047). */
function pkg_build_generation($version) {
	return preg_match('/[._](\d{6,12})$/D', (string)$version, $m) ? (int)$m[1] : null;
}

/* Net package changes over several builds, oldest first: an update keeps its first "from" and its last "to". */
function pkg_notes_merge_packages(array $builds, $limit = 200) {
	$net = array();
	foreach ($builds as $build) {
		$packages = is_array($build['platform']['packages'] ?? null) ? $build['platform']['packages'] : array();
		foreach (array('updated', 'added', 'removed') as $kind) {
			foreach ((is_array($packages[$kind] ?? null) ? $packages[$kind] : array()) as $item) {
				$name = is_array($item) ? (string)($item['name'] ?? '') : '';
				if ($name === '') {
					continue;
				}
				$origin = (string)($item['origin'] ?? '');
				$seen = $net[$name] ?? null;
				if ($kind === 'updated') {
					$net[$name] = array('kind' => (($seen['kind'] ?? '') === 'added') ? 'added' : 'updated',
					    'origin' => $origin, 'from' => $seen['from'] ?? (string)($item['from'] ?? ''),
					    'to' => (string)($item['to'] ?? ''), 'version' => (string)($item['to'] ?? ''));
				} elseif ($kind === 'added') {
					if ($seen !== null && $seen['kind'] === 'removed') {
						$net[$name] = array('kind' => 'updated', 'origin' => $origin, 'from' => $seen['version'],
						    'to' => (string)($item['version'] ?? ''), 'version' => (string)($item['version'] ?? ''));
					} else {
						$net[$name] = array('kind' => 'added', 'origin' => $origin, 'from' => '', 'to' => '',
						    'version' => (string)($item['version'] ?? ''));
					}
				} elseif ($seen !== null && $seen['kind'] === 'added') {
					unset($net[$name]);
				} else {
					$net[$name] = array('kind' => 'removed', 'origin' => $origin, 'from' => '', 'to' => '',
					    'version' => (string)($item['version'] ?? ($seen['from'] ?? '')));
				}
			}
		}
	}
	ksort($net);
	$out = array('available' => true, 'updated' => array(), 'added' => array(), 'removed' => array(),
	    'counts' => array('updated' => 0, 'added' => 0, 'removed' => 0), 'truncated' => false);
	foreach ($net as $name => $n) {
		$out['counts'][$n['kind']]++;
		if (count($out[$n['kind']]) >= $limit) {
			$out['truncated'] = true;
		} elseif ($n['kind'] === 'updated') {
			$out['updated'][] = array('name' => $name, 'from' => $n['from'], 'to' => $n['to'], 'origin' => $n['origin']);
		} else {
			$out[$n['kind']][] = array('name' => $name, 'version' => $n['version'], 'origin' => $n['origin']);
		}
	}
	return $out;
}

/*
 * A release document, in the shape System > Update and the REST changelog read,
 * from the Development notes log: the builds newer than the installed one, or
 * the latest few when the system is up to date. Null when the log is unusable.
 */
function pkg_update_notes_from_log($log, $installed_generation = null, $recent = 3, $cap = 30) {
	if (!is_array($log) || (($log['schema_version'] ?? '') !== PKG_NOTES_LOG_SCHEMA) ||
	    !is_array($log['entries'] ?? null)) {
		return null;
	}
	$entries = array();
	foreach ($log['entries'] as $entry) {
		if (is_array($entry) && is_int($entry['generation'] ?? null) && is_array($entry['changes'] ?? null)) {
			$entries[] = $entry;
		}
	}
	if (empty($entries)) {
		return null;
	}
	$chosen = array();
	if ($installed_generation !== null) {
		foreach ($entries as $entry) {
			if ($entry['generation'] > $installed_generation) {
				$chosen[] = $entry;
			}
		}
	}
	if (empty($chosen)) {
		$chosen = array_slice($entries, 0, max(1, (int)$recent));
	}
	$newest = $chosen[0];
	$oldest = $chosen[count($chosen) - 1];

	$changes = array();
	$seen = array();
	foreach ($chosen as $entry) {
		foreach ($entry['changes'] as $c) {
			if (!is_array($c) || trim((string)($c['title'] ?? '')) === '') {
				continue;
			}
			$identity = (string)$c['title'] . "\0" . (string)($c['scope'] ?? '');
			if (!isset($seen[$identity]) && count($changes) < $cap) {
				$seen[$identity] = true;
				$changes[] = $c;
			}
		}
	}
	$from = $oldest['platform']['freebsd']['from_commit'] ?? null;
	$from_ports = $oldest['platform']['freebsd']['from_ports_commit'] ?? null;
	$to = $newest['platform']['freebsd']['to_commit'] ?? ($newest['provenance']['freebsd'] ?? null);
	$to_ports = $newest['platform']['freebsd']['to_ports_commit'] ?? ($newest['provenance']['ports'] ?? null);
	$freebsd = array(
		'changed' => is_string($from) && is_string($to) && ($from !== $to),
		'ports_changed' => is_string($from_ports) && is_string($to_ports) && ($from_ports !== $to_ports),
		'from_commit' => is_string($from) ? $from : null, 'to_commit' => is_string($to) ? $to : null,
		'from_ports_commit' => is_string($from_ports) ? $from_ports : null,
		'to_ports_commit' => is_string($to_ports) ? $to_ports : null,
	);
	/* What main has that the Stable branch does not, kept by the publisher (cherry-picks left out). */
	$since_stable = null;
	$section = $log['since_stable'] ?? null;
	if (is_array($section) && is_array($section['changes'] ?? null)) {
		$listed = array();
		foreach ($section['changes'] as $c) {
			if (is_array($c) && trim((string)($c['title'] ?? '')) !== '') {
				$listed[] = $c;
			}
		}
		$since_stable = array('baseline' => (string)($section['baseline'] ?? ''),
		    'total' => max(count($listed), (int)($section['total'] ?? 0)), 'changes' => $listed);
	}
	return array(
		'schema_version' => 'freesense.download/v4',
		'channel' => 'devel',
		'release_id' => (string)($newest['version'] ?? '') . '-g' . $newest['generation'],
		'generation' => $newest['generation'],
		'published_at' => (string)($newest['published_at'] ?? ''),
		'notes_builds' => count($chosen),
		'notes_since' => (string)($oldest['published_at'] ?? ''),
		'since_stable' => $since_stable,
		'release_notes' => array(
			'schema_version' => 'freesense.release-notes/v2',
			'baseline_release_id' => null,
			'freesense' => $changes,
			'platform' => array('freebsd' => $freebsd, 'packages' => pkg_notes_merge_packages(array_reverse($chosen))),
		),
	);
}
?>
