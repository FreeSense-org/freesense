#!/usr/local/bin/php-cgi -f
<?php
/*
 * openvpn.tls-verify.php
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2011-2013 BSD Perimeter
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

/*
 * OpenVPN calls this script to validate a certificate
 *  This script is called ONCE per DEPTH of the certificate chain
 *  Normal operation would have two runs - one for the server certificate
 *  and one for the client certificate. Beyond that, you're dealing with
 *  intermediates.
 */

require_once("globals.inc");
require_once("config.inc");
require_once("interfaces.inc");

/* read data from command line */
if (isset($_GET['certdepth'])) {
	$cert_depth = $_GET['certdepth'];
	$cert_subject = urldecode($_GET['certsubject']);
	$allowed_depth = $_GET['depth'];
	$server_cn = $_GET['servercn'];
} else {
	$cert_depth = intval($argv[1]);
	$cert_subject = $argv[2];
}

/* Reserved for future use in case we decide to verify CNs and such as well
$subj = explode("/", $cert_subject);
foreach ($subj at $s) {
	list($n, $v) = explode("=", $s);
	if ($n == "CN") {
		$common_name = $v;
	}
}
*/

/* Replaced by sed with proper variables used below ( $server_cn and $allowed_depth ). */
//<template>

if (isset($allowed_depth) && ($cert_depth > $allowed_depth)) {
	logger(LOG_WARNING, localize_text("Certificate depth {$cert_depth} exceeded max allowed depth of {$allowed_depth}."), LOG_PREFIX_OPENVPN, LOG_AUTH);
	if (isset($_GET['certdepth'])) {
		echo "FAILED";
		return;
	} else {
		exit(1);
	}
}

preg_match('/\/var\/etc\/openvpn\/server(\d+)\/config\.ovpn/', $_GET['config'], $current_vpnid);
foreach (config_get_path('openvpn/openvpn-server', []) as $ovpns) {
	if (($ovpns['vpnid'] == $current_vpnid['1']) && ($ovpns['ocspcheck'] == 'yes')) {
		$capath = "/var/etc/openvpn/server{$ovpns['vpnid']}/ca/";
		$ca = lookup_ca($ovpns['caref']);
		$ca = $ca['item'];
		$cert_contents = base64_decode($ca['crt']);
		$cert_details = openssl_x509_parse($cert_contents);
		$issuer = $capath . $cert_details['hash'] . ".0";
		$serial = $_GET['serial'];
		$status_out = array();
		$status_rc = -1;
		exec("/usr/bin/openssl ocsp -issuer " . escapeshellarg($issuer)
			. " -no_nonce"
			. " -CApath " . escapeshellarg($capath)
			. " -url " . escapeshellarg($ovpns['ocspurl'])
			. " -serial " . escapeshellarg($serial) . " 2>&1", $status_out, $status_rc);
		$status_out = array_map('trim', $status_out);
		/* openssl prints the certificate status even when the signature of the
		 * answer is wrong or its validity period is over, so check those too. */
		if (($status_rc !== 0) ||
		    !in_array('Response verify OK', $status_out, true) ||
		    !in_array("{$serial}: good", $status_out, true) ||
		    !empty(preg_grep('/^WARNING: Status times invalid/', $status_out))) {
			logger(LOG_WARNING, localize_text("OCSP check failed for certificate serial %s: %s", $serial, implode(', ', array_slice($status_out, 0, 5))), LOG_PREFIX_OPENVPN, LOG_AUTH);
			echo "FAILED";
			return;
		}
		break;
	}
}

if (g_get('debug')) {
	logger(LOG_WARNING, localize_text("Found certificate %s with depth %s", $argv[2], $cert_depth), LOG_PREFIX_OPENVPN, LOG_AUTH);
}

if (isset($_GET['certdepth'])) {
	echo "OK";
} else {
	exit(0);
}

?>
