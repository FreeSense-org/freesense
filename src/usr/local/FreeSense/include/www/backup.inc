<?php
/*
 * backup.inc
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2004-2013 BSD Perimeter
 * Copyright (c) 2013-2016 Electric Sheep Fencing
 * Copyright (c) 2014-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2025-2026 The FreeSense Project
 * All rights reserved.
 *
 * originally based on m0n0wall (http://m0n0.ch/wall)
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

/* Allow additional execution time 0 = no limit. */
ini_set('max_execution_time', '0');
ini_set('max_input_time', '0');

/* omit no-cache headers because it confuses IE with file downloads */
$omit_nocacheheaders = true;
require_once("config.gui.inc");
require_once("config.lib.inc");
require_once("functions.inc");
require_once("filter.inc");
require_once("shaper.inc");
require_once("pkg-utils.inc");

$rrddbpath = "/var/db/rrd";
$rrdtool = "/usr/bin/nice -n20 /usr/local/bin/rrdtool";

function rrd_data_xml() {
	global $rrddbpath;
	global $rrdtool;

	$result = "\t<rrddata>\n";
	$rrd_files = glob("{$rrddbpath}/*.rrd");
	$xml_files = array();
	foreach ($rrd_files as $rrd_file) {
		$basename = basename($rrd_file);
		$xml_file = preg_replace('/\.rrd$/', ".xml", $rrd_file);
		exec("{$rrdtool} dump " . escapeshellarg($rrd_file) . ' ' . escapeshellarg($xml_file));
		$xml_data = file_get_contents($xml_file);
		unlink($xml_file);
		if ($xml_data !== false) {
			$result .= "\t\t<rrddatafile>\n";
			$result .= "\t\t\t<filename>{$basename}</filename>\n";
			$result .= "\t\t\t<xmldata>" . base64_encode(gzdeflate($xml_data)) . "</xmldata>\n";
			$result .= "\t\t</rrddatafile>\n";
		}
	}
	$result .= "\t</rrddata>\n";
	return $result;
}

function backup_xmldatafile($tab=false, $type='voucher') {
	global $g;

	$xmldata_files = glob("{$g['backuppath'][$type]}", GLOB_BRACE);
	if (empty($xmldata_files)) {
		return;
	}
	$t = ($tab) ? "\t" : "";
	$result = "{$t}\t<{$type}data>\n";
	foreach ($xmldata_files as $xmldata_file) {
		$basename = basename($xmldata_file);
		$data = file_get_contents($xmldata_file);
		if ($data !== false) {
			$result .= "{$t}\t\t<xmldatafile>\n";
			$result .= "{$t}\t\t\t<filename>{$basename}</filename>\n";
			$result .= "{$t}\t\t\t<data>" . base64_encode(gzdeflate($data)) . "</data>\n";
			$result .= "{$t}\t\t</xmldatafile>\n";
		}
	}
	$result .= "{$t}\t</{$type}data>\n";

	return $result;
}

function ssh_keys_xml() {
	global $ssh_keys, $sshConfigDir;

	$keyfiles = array();
	foreach ($ssh_keys as $key) {
		$keyfiles[] = "ssh_host_{$key['suffix']}key";
		$keyfiles[] = "ssh_host_{$key['suffix']}key.pub";
	}

	$result = "\t<sshdata>\n";
	foreach ($keyfiles as $f2c) {
		$keyfile = "{$sshConfigDir}/{$f2c}";
		if (file_exists($keyfile) && (filesize($keyfile) != 0)) {
			$result .= "\t\t<sshkeyfile>\n";
			$result .= "\t\t\t<filename>{$f2c}</filename>\n";
			$result .= "\t\t\t<xmldata>" . base64_encode(gzdeflate(file_get_contents($keyfile))) . "</xmldata>\n";
			$result .= "\t\t</sshkeyfile>\n";
		} else {
			return;
		}
	}
	$result .= "\t</sshdata>\n";
	return $result;
}

function check_and_returnif_section_exists($section) {
	if (is_array(config_get_path($section))) {
		return true;
	}
	return false;
}

function freesense_package_restore_preview_dir() {
	global $g;
	return "{$g['tmp_path']}/package-restore-preview";
}

function freesense_package_restore_parse_xml($data, $restorearea = '') {
	$parse_data = $data;
	$roots = array('freesense', 'pfsense', 'opnsense');
	if ($restorearea === 'installedpackages' &&
	    !preg_match('/<\s*(?:freesense|pfsense|opnsense)\s*>/i', $data)) {
		$parse_data = preg_replace('/<\?xml[^>]*>\s*/i', '', $data);
		$parse_data = "<freesense>\n{$parse_data}\n</freesense>\n";
	}
	$temporary = tempnam('/tmp', 'fs-restore-parse-');
	if ($temporary === false) {
		return false;
	}
	file_put_contents($temporary, $parse_data);
	$parsed = parse_xml_config($temporary, $roots);
	@unlink($temporary);
	return is_array($parsed) ? $parsed : false;
}

function freesense_package_restore_cleanup_previews() {
	$directory = freesense_package_restore_preview_dir();
	foreach (glob("{$directory}/*.json") ?: array() as $metadata_path) {
		$metadata = freesense_package_restore_read_json($metadata_path);
		if (!is_array($metadata) || (int)($metadata['expires_at'] ?? 0) < time()) {
			$token = basename($metadata_path, '.json');
			@unlink("{$directory}/{$token}.xml");
			@unlink($metadata_path);
		}
	}
}

/*
 * $local_file is set only by server-side callers (the remote backup restore)
 * for a file the firewall downloaded itself; it bypasses the upload check.
 */
function freesense_package_restore_create_preview($post, $postfiles, $local_file = null) {
	$errors = array();
	$upload = $postfiles['conffile']['tmp_name'] ?? '';
	if ($local_file !== null) {
		$upload = is_file($local_file) ? $local_file : '';
	} elseif (!is_uploaded_file($upload)) {
		$upload = '';
	}
	if ($upload === '' || !filesize($upload)) {
		return array('input_errors' => array(gettext(
		    'A readable configuration file is required for restore preview.')));
	}
	$data = file_get_contents($upload);
	if ($data === false) {
		return array('input_errors' => array(gettext(
		    'The uploaded configuration could not be read.')));
	}
	if (!empty($post['decrypt'])) {
		if (empty($post['decrypt_password']) ||
		    !tagfile_deformat($data, $data, 'config.xml')) {
			return array('input_errors' => array(gettext(
			    'The encrypted configuration or password is invalid.')));
		}
		$data = decrypt_data($data, $post['decrypt_password']);
		if (empty($data)) {
			return array('input_errors' => array(gettext(
			    'File decryption failed. Incorrect password or invalid file.')));
		}
	}

	$restorearea = (string)($post['restorearea'] ?? '');
	require_once('config_import_guard.inc');
	require_once('config_import_pkgmap.inc');
	$lineage = freesense_config_detect_lineage($data);
	if ($restorearea === '' &&
	    ($lineage === 'pfsense' || $lineage === 'opnsense')) {
		$converted = freesense_config_convert_foreign($data, $lineage);
		$data = $converted['xml'];
		$lineage = 'freesense';
	}
	$parsed = freesense_package_restore_parse_xml($data, $restorearea);
	if ($parsed === false) {
		return array('input_errors' => array(gettext(
		    'The uploaded configuration could not be parsed for preview.')));
	}

	$catalog = freesense_import_pkg_catalog();
	$preview_config = $parsed;
	$analysis = freesense_package_restore_extract(
	    $preview_config, $catalog, null);
	$token = bin2hex(random_bytes(24));
	$directory = freesense_package_restore_preview_dir();
	if (!is_dir($directory) && !mkdir($directory, 0700, true)) {
		return array('input_errors' => array(gettext(
		    'The restore preview could not be staged securely.')));
	}
	@chmod($directory, 0700);
	$xml_path = "{$directory}/{$token}.xml";
	if (file_put_contents($xml_path, $data, LOCK_EX) === false) {
		return array('input_errors' => array(gettext(
		    'The restore preview could not be staged securely.')));
	}
	@chmod($xml_path, 0600);
	$metadata = array(
		'schema_version' => FREESENSE_PACKAGE_RESTORE_SCHEMA,
		'expires_at' => time() + 1800,
		'session' => hash('sha256', session_id()),
		'restorearea' => $restorearea,
		'lineage' => $lineage,
		'xml_sha256' => hash('sha256', $data),
		'catalog' => $catalog,
	);
	if (!freesense_package_restore_atomic_json(
	    "{$directory}/{$token}.json", $metadata)) {
		@unlink($xml_path);
		return array('input_errors' => array(gettext(
		    'The restore preview could not be staged securely.')));
	}
	freesense_package_restore_cleanup_previews();
	return array(
		'input_errors' => $errors,
		'token' => $token,
		'packages' => $analysis['packages'],
		'catalog_available' => ($catalog !== null),
		'restorearea' => $restorearea,
	);
}

function freesense_package_restore_apply_preview($token, $selected) {
	if (!is_string($token) || !preg_match('/^[0-9a-f]{48}$/D', $token)) {
		return array('input_errors' => array(gettext('The restore preview token is invalid.')));
	}
	$directory = freesense_package_restore_preview_dir();
	$metadata_path = "{$directory}/{$token}.json";
	$xml_path = "{$directory}/{$token}.xml";
	$metadata = freesense_package_restore_read_json($metadata_path);
	$data = is_readable($xml_path) ? file_get_contents($xml_path) : false;
	if (!is_array($metadata) || $data === false ||
	    (int)($metadata['expires_at'] ?? 0) < time() ||
	    !hash_equals((string)($metadata['session'] ?? ''),
	        hash('sha256', session_id())) ||
	    !hash_equals((string)($metadata['xml_sha256'] ?? ''),
	        hash('sha256', $data))) {
		return array('input_errors' => array(gettext(
		    'The restore preview expired or no longer belongs to this session.')));
	}
	require_once('config_import_pkgmap.inc');
	$catalog = freesense_import_pkg_catalog();
	if ($catalog === null) {
		$catalog = $metadata['catalog'] ?? null;
	}
	$restorearea = (string)($metadata['restorearea'] ?? '');
	$parsed = freesense_package_restore_parse_xml($data, $restorearea);
	if ($parsed === false) {
		return array('input_errors' => array(gettext(
		    'The staged restore configuration is no longer readable.')));
	}
	$result = freesense_package_restore_extract(
	    $parsed, $catalog, is_array($selected) ? $selected : array());
	if ($restorearea === 'installedpackages') {
		$data = dump_xml_config(
		    $parsed['installedpackages'] ?? array(), 'installedpackages');
	} else {
		$data = dump_xml_config($parsed, g_get('xml_rootobj'));
	}
	if (file_put_contents($xml_path, $data, LOCK_EX) === false) {
		return array('input_errors' => array(gettext(
		    'The sanitized restore configuration could not be staged.')));
	}
	@chmod($xml_path, 0600);
	return array(
		'input_errors' => array(),
		'path' => $xml_path,
		'metadata_path' => $metadata_path,
		'restorearea' => $restorearea,
		'result' => $result,
	);
}

function execPost($post, $postfiles, $ui = true) {
	global $g;

	unset($input_errors);

	if ($post['restore']) {
		$mode = "restore";
	} else if ($post['download']) {
		$mode = "download";
	}
	if ($post["nopackages"] <> "") {
		$options = "nopackages";
	}

	if ($mode) {
		if ($mode == "download") {
			if ($post['encrypt']) {
				if (!$post['encrypt_password'] || ($post['encrypt_password'] != $post['encrypt_password_confirm'])) {
					$input_errors[] = gettext("Supplied password and confirmation do not match.");
				}
			}

			if (!$input_errors) {
				$host = config_get_path('system/hostname') . '.' . config_get_path('system/domain');
				$name = "config-{$host}-".date("YmdHis").".xml";
				$data = "";

				if ($options == "nopackages") {
					$data = config_get_path('', []);
					unset($data['installedpackages']);
					if (!$post['backuparea']) {
						/* backup entire configuration */
						$data = dump_xml_config($data, g_get('xml_rootobj'));
					} else {
						/* backup specific area of configuration */
						$data = array_get_path($data, $post['backuparea'], []);
						$data = dump_xml_config($data, $post['backuparea']);
						$data = str_replace("<?xml version=\"1.0\"?>", "", $data);
						$name = "{$post['backuparea']}-{$name}";
					}
				} else {
					if (!$post['backuparea']) {
						/* backup entire configuration */
						$data = file_get_contents("{$g['conf_path']}/config.xml");
					} else if ($post['backuparea'] === "rrddata") {
						$data = rrd_data_xml();
						$name = "{$post['backuparea']}-{$name}";
					} else if (array_key_exists($post['backuparea'], g_get('backuppath')) && $post['backupdata']) {
						$data = backup_config_section($post['backuparea']);
						$data = clear_tagdata($post['backuparea'], $data);
						$dataxml = backup_xmldatafile(false, $post['backuparea']);
						$closing_tag = "</{$post['backuparea']}>";
						$data = str_replace($closing_tag, $dataxml . $closing_tag, $data);
						$name = "{$post['backuparea']}-{$name}";
					} else {
						/* backup specific area of configuration */
						$data = backup_config_section($post['backuparea']);
						$name = "{$post['backuparea']}-{$name}";
					}
				}

				if ($post['backuparea'] != "rrddata") {
					$data = clear_tagdata('rrd', $data);
				}

				if (!$post['backuparea'] && $post['backupdata']) {
					foreach (g_get('backuppath') as $bk => $path) {
						if (!empty(config_get_path($bk))) {
							$data = clear_tagdata($bk, $data);
							$dataxml = backup_xmldatafile(true, $bk);
							$closing_tag = "\t</{$bk}>";
							$data = str_replace($closing_tag, $dataxml . $closing_tag, $data);
						}
					}
				}

				/* If the config on disk contains any rrddata/sshdata tags, remove them to
				 * avoid forming invalid XML in the resulting backup.
				 * See Redmine issues:
				 * upstream issue 8994
				 * upstream issue 10508
				 * upstream issue 13132
				 */
				foreach (array('rrd', 'ssh') as $tag) {
					/* Match across multiple lines for the tags and data within to remove */
					$data = preg_replace("/[[:blank:]]*<{$tag}data>.*<\\/{$tag}data>[[:blank:]]*\n*/s", "", $data);
					$data = preg_replace("/[[:blank:]]*<{$tag}data\\/>[[:blank:]]*\n*/", "", $data);
				}

				if (($post['backuparea'] != "rrddata") && !$post['donotbackuprrd']) {
					$rrd_data_xml = rrd_data_xml();
					$closing_tag = "</" . g_get('xml_rootobj') . ">";
					$data = str_replace($closing_tag, $rrd_data_xml . $closing_tag, $data);
				}

				if ($post['backupssh']) {
					$ssh_keys_xml = ssh_keys_xml();
					$closing_tag = "</" . g_get('xml_rootobj') . ">";
					$data = str_replace($closing_tag, $ssh_keys_xml . $closing_tag, $data);
				}

				if ($post['encrypt']) {
					$data = encrypt_data($data, $post['encrypt_password']);
					tagfile_reformat($data, $data, "config.xml");
				}

				if ($ui) {
					send_user_download('data', $data, $name);
				} else {
					return json_encode(array("contents" => base64_encode($data), "name" => $name));
				}
			}
		}

		if ($mode == "restore") {
			if ($post['decrypt']) {
				if (!$post['decrypt_password']) {
					$input_errors[] = gettext("A password for decryption must be supplied and confirmed.");
				}
			}

			if (!$input_errors) {
				if (!$ui || is_uploaded_file($postfiles['conffile']['tmp_name'])) {
					/* check for empty file */
					if (!filesize($postfiles['conffile']['tmp_name'])) {
						$input_errors[] = gettext("The uploaded file is empty.");
					} else {

						/* read the file contents */
						$data = file_get_contents($postfiles['conffile']['tmp_name']);
						if (!$data) {
							$input_errors[] = gettext("Warning, could not read file {$postfiles['conffile']['tmp_name']}");
						} elseif ($post['decrypt']) {
							if (!tagfile_deformat($data, $data, "config.xml")) {
								$input_errors[] = sprintf(gettext(
								    "The uploaded file does not appear to contain an encrypted %s configuration."),
								    g_get('product_label'));
							} else {
								$data = decrypt_data($data, $post['decrypt_password']);
								if (empty($data)) {
									$input_errors[] = gettext("File decryption failed. Incorrect password or file is invalid.");
								}
							}
						}
					}

					/* If the config on disk contains duplicate or empty rrddata/sshdata
					 * tags, remove them to avoid XML parsing errors.
					 * See Redmine issues
					 * upstream issue 8994
					 * upstream issue 10508
					 * upstream issue 13132
					 */
					foreach (array('rrd', 'ssh') as $tag) {
						/* Look for empty tags (no data) */
						$data = preg_replace("/<{$tag}data><\\/{$tag}data>/", "", $data);
						$data = preg_replace("/<{$tag}data\\/>/", "", $data);
						/* Match across multiple lines for the tags and data within to remove,
						 * but use an ungreedy match and a limit to ensure only the most
						 * recent entry is retained.
						 */
						$data_pattern = "/[[:blank:]]*<{$tag}data>.*<\\/{$tag}data>[[:blank:]]*\n*/sU";
						$dmatch = [];
						preg_match_all($data_pattern, $data, $dmatch);
						/* More than one match, so remove all but one. */
						if (count($dmatch[0]) > 1) {
							$data = preg_replace($data_pattern, "", $data, (count($dmatch[0]) - 1));
						}
					}

					/* Foreign-config guard: if this is an OPNsense or (older/
					 * foreign) pfSense config, convert it to a FreeSense config
					 * before restoring, so a foreign schema cannot brick the box.
					 * Only acts on a full restore of a foreign lineage; a normal
					 * FreeSense config is untouched. See config_import_guard.inc.
					 */
					if (!$post['restorearea'] && !$input_errors && is_string($data) && $data !== "") {
						require_once('config_import_guard.inc');
						require_once('config_import_pkgmap.inc');
						$fs_lineage = freesense_config_detect_lineage($data);
						if (in_array($fs_lineage, array('freesense', 'pfsense', 'opnsense'), true)) {
							/* Auto-map packages before conversion can strip
							 * <installedpackages>. Do this for native FreeSense
							 * restores too: installer-converted pfSense backups
							 * already have a <freesense> root, and native backups
							 * should also offer to reinstall their packages. */
							$fs_pkg_summary = '';
							$fs_tmp = tempnam('/tmp', 'fsimport');
							if ($fs_tmp !== false) {
								file_put_contents($fs_tmp, $data);
								$fs_srcconf = parse_xml_config($fs_tmp,
								    array('pfsense', 'opnsense', 'freesense'));
								@unlink($fs_tmp);
								if (is_array($fs_srcconf)) {
									$fs_cat = freesense_import_pkg_catalog();
									$fs_maps = freesense_import_map_all_packages(
									    $fs_srcconf, $fs_lineage, $fs_cat);
									$fs_install = array();
									$fs_skip = array();
									foreach ($fs_maps as $mp) {
										if ($mp['precheck'] && $mp['target'] !== '') {
											$fs_install[] = $mp['target'];
										} elseif ($mp['confidence'] === 'guess' && $mp['target'] !== '') {
											$fs_install[] = $mp['target'] . '?';
										} elseif ($mp['confidence'] === 'none') {
											$fs_skip[] = $mp['source'];
										}
									}
									if (!empty($fs_install)) {
										$fs_pkg_summary .= ' ' . sprintf(gettext(
										    "Packages to reinstall (\"?\" = please confirm): %s."),
										    implode(', ', $fs_install));
									}
									if (!empty($fs_skip)) {
										$fs_pkg_summary .= ' ' . sprintf(gettext(
										    "No FreeSense equivalent (skipped): %s."),
										    implode(', ', $fs_skip));
									}
									/* stage the confident package list for a
									 * post-reboot reinstall prompt */
									if (!empty($fs_install)) {
										@file_put_contents('/conf/import_packages',
										    implode("\n", array_filter($fs_install,
										        function($p) { return substr($p, -1) !== '?'; })) . "\n");
									}
								}
							}
							if ($fs_lineage === 'pfsense' || $fs_lineage === 'opnsense') {
								$fs_conv = freesense_config_convert_foreign($data, $fs_lineage);
								$data = $fs_conv['xml'];
								$savemsg = sprintf(gettext(
								    "Detected and converted a %s configuration to FreeSense before restoring. %s%s"),
								    strtoupper($fs_lineage),
								    implode(' ', $fs_conv['notes']),
								    $fs_pkg_summary);
							} elseif ($fs_pkg_summary !== '') {
								$savemsg = sprintf(gettext(
								    "FreeSense configuration accepted.%s"),
								    $fs_pkg_summary);
							}
						}
						unset($fs_lineage, $fs_conv, $fs_srcconf, $fs_maps, $fs_cat,
						    $fs_install, $fs_skip, $fs_pkg_summary, $fs_tmp);
					}

					if ($post['restorearea'] && !$input_errors) {
						/* restore a specific area of the configuration */
						if (!stristr($data, "<" . $post['restorearea'] . ">")) {
							$input_errors[] = gettext("An area to restore was selected but the correct xml tag could not be located.");
						} else {
							if (!restore_config_section($post['restorearea'], $data)) {
								$input_errors[] = gettext("An area to restore was selected but the correct xml tag could not be located.");
							} else {
								$conf_change = false;
								if (config_get_path('rrddata')) {
									restore_rrddata();
									config_del_path('rrddata');
									$conf_change = true;
								}
								if (config_get_path('sshdata')) {
									restore_sshdata();
									config_del_path('sshdata');
									$conf_change = true;
								}
								if (!empty(config_get_path("{$post['restorearea']}/{$post['restorearea']}data"))) {
									restore_xmldatafile($post['restorearea']);
									config_del_path("{$post['restorearea']}/{$post['restorearea']}data");
									$conf_change = true;
								}
								if ($conf_change) {
									write_config(sprintf(gettext("Unset RRD and extra data from configuration after restoring %s configuration area"), $post['restorearea']));
									convert_config();
								}
								filter_configure();
								if ($post['restorearea'] == 'installedpackages') {
									require_once('package_restore.inc');
									if (empty($post['package_restore_prepared'])) {
										freesense_package_restore_prepare_active(
										    null, 'package-area-restore', true);
									}
									touch("{$g['conf_path']}/needs_package_sync");
									mark_subsystem_dirty("restore");
									$savemsg = gettext(
									    "Package settings have been isolated for reconciliation. The firewall is now rebooting.");
								} elseif ($post['restorearea'] == 'system') {
									/*
									 * System contains the WebGUI protocol, port and
									 * certificate reference. Reboot so the active nginx
									 * listener cannot remain out of sync with the
									 * restored settings.
									 */
									mark_subsystem_dirty("restore");
									$savemsg = gettext("The System configuration has been restored. The firewall is now rebooting.");
								} else {
									$savemsg = gettext("The configuration area has been restored. The firewall may need to be rebooted.");
								}
							}
						}
					} elseif (!$input_errors) {
						if (!stristr($data, "<" . g_get('xml_rootobj') . ">")) {
							$input_errors[] = sprintf(gettext("A full configuration restore was selected but a %s tag could not be located."), g_get('xml_rootobj'));
						} else {
							/* restore the entire configuration */
							file_put_contents($postfiles['conffile']['tmp_name'], $data);
							if (config_install($postfiles['conffile']['tmp_name']) == 0) {
								/* Save current pkg repo to re-add on new config */
								unset($pkg_repo_conf_path);
								if (config_path_enabled('system', 'pkg_repo_conf_path')) {
									$pkg_repo_conf_path = config_get_path('system/pkg_repo_conf_path');
								}

								/* this will be picked up by /index.php */
								mark_subsystem_dirty("restore");
								touch("/conf/needs_package_sync");
								config_read_file(true);
								if (empty($post['package_restore_prepared'])) {
									require_once('package_restore.inc');
									freesense_package_restore_prepare_active(
									    null, 'full-config-restore', true);
								}

								/* Restore previously pkg repo configured */
								$pkg_repo_restored = false;
								if (isset($pkg_repo_conf_path)) {
									config_set_path('system/pkg_repo_conf_path', $pkg_repo_conf_path);
									$pkg_repo_restored = true;
								} elseif (config_path_enabled('system', 'pkg_repo_conf_path')) {
									config_del_path('system/pkg_repo_conf_path');
									$pkg_repo_restored = true;
								}

								if ($pkg_repo_restored) {
									write_config(gettext("Removing pkg repository set after restoring full configuration"));
									pkg_update(true);
								}

								if (file_exists("/boot/loader.conf")) {
									$loaderconf = file_get_contents("/boot/loader.conf");
									if (strpos($loaderconf, "console=\"comconsole") ||
									    strpos($loaderconf, "boot_serial=\"YES")) {
										config_set_path('system/enableserial', true);
										write_config(gettext("Restore serial console enabling in configuration."));
									}
									unset($loaderconf);
								}
								if (file_exists("/boot/loader.conf.local")) {
									$loaderconf = file_get_contents("/boot/loader.conf.local");
									if (strpos($loaderconf, "console=\"comconsole") ||
									    strpos($loaderconf, "boot_serial=\"YES")) {
										config_set_path('system/enableserial', true);
										write_config(gettext("Restore serial console enabling in configuration."));
									}
									unset($loaderconf);
								}
								/* extract out rrd items, unset from config array when done */
								$conf_change = false;
								if (config_get_path('rrddata')) {
									restore_rrddata();
									config_del_path('rrddata');
									$conf_change = true;
								}
								if (config_get_path('sshdata')) {
									restore_sshdata();
									config_del_path('sshdata');
									$conf_change = true;
								}
								foreach (g_get('backuppath') as $bk => $path) {
									if (!empty(config_get_path("{$bk}/{$bk}data"))) {
										restore_xmldatafile($bk);
										config_del_path("{$bk}/{$bk}data");
										$conf_change = true;
									}
								}
								if ($conf_change) {
									write_config(gettext("Unset RRD and extra data from configuration after full restore."));
									convert_config();
								}
								if (is_array(config_get_path('captiveportal'))) {
									foreach (config_get_path('captiveportal', []) as $cp) {
										if (isset($cp['enable'])) {
											/* for some reason ipfw doesn't init correctly except on bootup sequence */
											mark_subsystem_dirty("restore");
											break;
										}
									}
								}
								console_configure();
								/* Defence-in-depth after a full restore: re-assert
								 * the FreeBSD base users/groups and the console-menu
								 * login shell so an imported config can never leave
								 * the box unbootable or lock you out. Idempotent. */
								require_once('config_import_guard.inc');
								freesense_config_sanitize_base_os();
								if (is_interface_mismatch() == true) {
									touch("/var/run/interface_mismatch_reboot_needed");
									clear_subsystem_dirty("restore");
									convert_config();
									if ($ui) {
										header("Location: interfaces_assign.php");
									}
									exit;
								}
								if (is_interface_vlan_mismatch() == true) {
									touch("/var/run/interface_mismatch_reboot_needed");
									clear_subsystem_dirty("restore");
									convert_config();
									if ($ui) {
										header("Location: interfaces_assign.php");
									}
									exit;
								}
							} else {
								$input_errors[] = gettext("The configuration could not be restored.") .
								    (empty($GLOBALS['fleet_lock_blocked']) ? '' : ' ' . htmlspecialchars($GLOBALS['fleet_lock_blocked']));
							}
						}
					}
				} else {
					$input_errors[] = gettext("The configuration could not be restored (file upload error).");
				}
			}
		}
	}

	return array("input_errors" => $input_errors, "savemsg" => $savemsg);
}

// Compose a list of recent backups formatted as a JSON array
function listBackupsJSON() {
	global $g;

	cleanup_backupcache(false);

	$raw = unserialize_data(file_get_contents(g_get('cf_conf_path') . "/backup/backup.cache"), []);

	$backups = array();
	foreach($raw as $key => $value) {
	    $backups[] = array("time" => $key, "desc" => $value['description'], "size" => $value['filesize'], "vers" => $value['version']);
	}

	return json_encode($backups);
}
