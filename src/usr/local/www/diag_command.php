<?php
/*
 * diag_command.php
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2004-2013 BSD Perimeter
 * Copyright (c) 2013-2016 Electric Sheep Fencing
 * Copyright (c) 2014-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2025-2026 The FreeSense Project
 * All rights reserved.
 *
 * Exec+ v1.02-000 - Copyright 2001-2003, All rights reserved
 * Created by technologEase (http://www.technologEase.com)
 * (modified for m0n0wall by Manuel Kasper <mk@neon1.net>)\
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

##|+PRIV
##|*IDENT=page-diagnostics-command
##|*NAME=Diagnostics: Command
##|*DESCR=Allow access to the 'Diagnostics: Command' page.
##|*WARN=standard-warning-root
##|*MATCH=diag_command.php*
##|-PRIV

$allowautocomplete = true;

require_once("guiconfig.inc");

$diag_tmp = realpath(g_get('tmp_path'));
$submit = $_POST['submit'] ?? '';

if ($submit == "DOWNLOAD") {
	$requested = realpath($_POST['dlPath'] ?? '');
	if ($diag_tmp !== false && $requested !== false && is_file($requested) &&
	    strncmp($requested, $diag_tmp . DIRECTORY_SEPARATOR, strlen($diag_tmp) + 1) === 0) {
	session_cache_limiter('public');
		send_user_download('file', $requested);
	} else {
		$input_errors[] = gettext('Downloads are restricted to regular files in the diagnostics temporary directory.');
	}
} else if ($submit == "UPLOAD" && isset($_FILES['ulfile']) &&
    is_uploaded_file($_FILES['ulfile']['tmp_name'])) {
	$name = basename($_FILES['ulfile']['name']);
	if ($diag_tmp === false) {
		$input_errors[] = gettext('The diagnostics temporary directory is unavailable.');
	} elseif ($name === '' || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/', $name)) {
		$input_errors[] = gettext('The upload filename contains unsupported characters.');
	} elseif ((int)$_FILES['ulfile']['size'] > 32 * 1024 * 1024) {
		$input_errors[] = gettext('Diagnostic uploads are limited to 32 MiB.');
	} else {
		$destination = $diag_tmp . DIRECTORY_SEPARATOR . $name;
		if (!move_uploaded_file($_FILES['ulfile']['tmp_name'], $destination)) {
			$input_errors[] = gettext('The uploaded file could not be saved.');
		} else {
			chmod($destination, 0600);
			$ulmsg = sprintf(gettext('Uploaded file to %s.'), htmlspecialchars($destination));
		}
	}
}

// Function: is Blank
// Returns true or false depending on blankness of argument.

function isBlank($arg) {
	return preg_match("/^\s*$/", (string)$arg);
}

// Function: Puts
// Put string, Ruby-style.

function puts($arg) {
	echo "$arg\n";
}

$pgtitle = array(gettext("Diagnostics"), gettext("Command Prompt"));
include("head.inc");

if (!empty($input_errors)) {
	print_input_errors($input_errors);
}
?>
<style>
.fs-cmd-card .panel-title { display: flex; align-items: center; gap: var(--fs-sp-2); }
.fs-cmd-card .panel-title > i { color: var(--fs-text-muted); }
.fs-danger-card.fs-cmd-card .panel-title > i { color: var(--fs-warn); }
.fs-cmd-body { display: flex; flex-direction: column; gap: var(--fs-sp-3); padding: var(--fs-sp-4); }
.fs-cmd-body > p { margin: 0; }
.fs-cmd-actions { display: flex; flex-wrap: wrap; align-items: center; gap: var(--fs-sp-2); }
.fs-cmd-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--fs-sp-4); margin-bottom: var(--fs-sp-5); }
.fs-cmd-grid > .panel { margin-bottom: 0; }
.fs-cmd-output .panel-title code { margin-left: var(--fs-sp-2); color: var(--fs-text-muted); font-weight: 400; }
.fs-cmd-errlines { max-height: 9rem; margin: 0 var(--fs-sp-4) var(--fs-sp-3); padding: var(--fs-sp-2) var(--fs-sp-3); overflow: auto; white-space: nowrap;
	border: 1px solid var(--fs-border); border-radius: var(--fs-r-sm); background: var(--fs-surface-raised); font-family: var(--fs-font-mono); font-size: var(--fs-fs-sm); line-height: 1.5; }
.fs-cmd-errlines .fs-cmd-margin { color: var(--fs-text-muted); }
.fs-cmd-errlabel { margin: var(--fs-sp-3) var(--fs-sp-4) var(--fs-sp-2); font-weight: 600; }
#txtPHPCommand { min-height: 12rem; }
@media (max-width: 767.98px) { .fs-cmd-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
<script type="text/javascript">
//<![CDATA[
	// Create recall buffer array (of encoded strings).
<?php

if (isBlank($_POST['txtRecallBuffer'] ?? '')) {
	puts("	 var arrRecallBuffer = new Array;");
} else {
	puts("	 var arrRecallBuffer = new Array(");
	$arrBuffer = explode("&", $_POST['txtRecallBuffer']);
	for ($i = 0; $i < (count($arrBuffer) - 1); $i++) {
		puts("		'" . htmlspecialchars($arrBuffer[$i], ENT_QUOTES | ENT_HTML401) . "',");
	}
	puts("		'" . htmlspecialchars($arrBuffer[count($arrBuffer) - 1], ENT_QUOTES | ENT_HTML401) . "'");
	puts("	 );");
}
?>

	// Set pointer to end of recall buffer.
	var intRecallPtr = arrRecallBuffer.length-1;

	// Functions to extend String class.
	function str_encode() { return escape( this ) }
	function str_decode() { return unescape( this ) }

	// Extend string class to include encode() and decode() functions.
	String.prototype.encode = str_encode
	String.prototype.decode = str_decode

	// Function: is Blank
	// Returns boolean true or false if argument is blank.
	function isBlank( strArg ) { return strArg.match( /^\s*$/ ) }

	// Function: frmExecPlus onSubmit (event handler)
	// Builds the recall buffer from the command string on submit.
	function frmExecPlus_onSubmit( form ) {

		if (!isBlank(form.txtCommand.value)) {
			// If this command is repeat of last command, then do not store command.
			if (form.txtCommand.value.encode() == arrRecallBuffer[arrRecallBuffer.length-1]) { return true }

			// Stuff encoded command string into the recall buffer.
			if (isBlank(form.txtRecallBuffer.value)) {
				form.txtRecallBuffer.value = form.txtCommand.value.encode();
			} else {
				form.txtRecallBuffer.value += '&' + form.txtCommand.value.encode();
			}
		}

		return true;
	}

	// Function: btnRecall onClick (event handler)
	// Recalls command buffer going either up or down.
	function btnRecall_onClick( form, n ) {

		// If nothing in recall buffer, then do nothing.
		if (!arrRecallBuffer.length) {
			form.txtCommand.focus();
			return;
		}

		// Increment recall buffer pointer in positive or negative direction
		// according to <n>.
		intRecallPtr += n;

		// Make sure the buffer stays circular.
		if (intRecallPtr < 0) { intRecallPtr = arrRecallBuffer.length - 1 }
		if (intRecallPtr > (arrRecallBuffer.length - 1)) { intRecallPtr = 0 }

		// Recall the command.
		form.txtCommand.value = arrRecallBuffer[intRecallPtr].decode();
	}

	// Function: Reset onClick (event handler)
	// Resets form on reset button click event.
	function Reset_onClick( form ) {

		// Reset recall buffer pointer.
		intRecallPtr = arrRecallBuffer.length;

		// Clear form (could have spaces in it) and return focus ready for cmd.
		form.txtCommand.value = '';
		form.txtCommand.focus();

		return true;
	}

	events.push(function() {
		var form = document.forms.frmExecPlus;

		form.addEventListener('submit', function () {
			frmExecPlus_onSubmit(form);
		});
		document.getElementById('btnRecallPrev').addEventListener('click', function () {
			btnRecall_onClick(form, -1);
		});
		document.getElementById('btnRecallNext').addEventListener('click', function () {
			btnRecall_onClick(form, 1);
		});
		document.getElementById('btnCmdClear').addEventListener('click', function () {
			Reset_onClick(form);
		});
		if (!arrRecallBuffer.length) {
			document.getElementById('btnRecallPrev').disabled = true;
			document.getElementById('btnRecallNext').disabled = true;
		}
	});
//]]>
</script>
<?php

if (isBlank($_POST['txtCommand'] ?? '') && isBlank($_POST['txtPHPCommand'] ?? '') && isBlank($ulmsg ?? '')) {
	print_callout(gettext("The capabilities offered here can be dangerous. No support is available. Use them at your own risk!"), 'danger', gettext('Advanced Users Only'));
}

if (($_POST['submit'] ?? '') == "EXEC" && !isBlank($_POST['txtCommand'] ?? '')):?>
	<div class="panel panel-default fs-cmd-output">
		<div class="panel-heading">
			<h2 class="panel-title"><?=gettext('Shell output')?><code><?=htmlspecialchars($_POST['txtCommand'])?></code></h2>
			<button type="button" class="btn btn-sm btn-outline-secondary" data-fs-copy="#cmd-output">
				<i class="fa-regular fa-copy icon-embed-btn" aria-hidden="true"></i><?=gettext('Copy')?>
			</button>
		</div>
<?php
	putenv("PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin");
	putenv("SCRIPT_FILENAME=" . strtok($_POST['txtCommand'], " "));
	$output = array();
	exec($_POST['txtCommand'] . ' 2>&1', $output);

	$output = implode("\n", $output);
	print('<pre class="fs-console" id="cmd-output">' . htmlspecialchars($output) . "</pre>");
?>
	</div>
<?php endif; ?>

<form action="diag_command.php" method="post" enctype="multipart/form-data" name="frmExecPlus">
	<div class="panel panel-default fs-danger-card fs-danger-card--wide fs-cmd-card">
		<div class="panel-heading"><h2 class="panel-title"><i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i><?=gettext('Execute shell command')?></h2></div>
		<div class="fs-cmd-body">
			<p class="fs-muted small"><?=gettext('Runs as root. Commands that wait for input or never finish will hang this page.')?></p>
			<div class="input-group">
				<button type="button" class="btn btn-outline-secondary" id="btnRecallPrev" name="btnRecallPrev" title="<?=gettext("Recall Previous Command")?>" aria-label="<?=gettext("Recall Previous Command")?>">
					<i class="fa-solid fa-angles-left" aria-hidden="true"></i>
				</button>
				<input id="txtCommand" name="txtCommand" placeholder="<?=gettext('Command')?>" type="text" class="form-control fs-mono" aria-label="<?=gettext('Command')?>" value="<?=htmlspecialchars($_POST['txtCommand'] ?? '')?>" />
				<button type="button" class="btn btn-outline-secondary" id="btnRecallNext" name="btnRecallNext" title="<?=gettext("Recall Next Command")?>" aria-label="<?=gettext("Recall Next Command")?>">
					<i class="fa-solid fa-angles-right" aria-hidden="true"></i>
				</button>
			</div>
			<input type="hidden" name="txtRecallBuffer" value="<?=htmlspecialchars($_POST['txtRecallBuffer'] ?? '') ?>" />
			<div class="fs-cmd-actions">
				<button name="submit" type="submit" class="btn btn-primary" value="EXEC" title="<?=gettext("Execute the entered command")?>" data-fs-busy="true">
					<i class="fa-solid fa-bolt icon-embed-btn" aria-hidden="true"></i><?=gettext("Execute"); ?>
				</button>
				<button type="button" class="btn btn-outline-secondary" id="btnCmdClear" title="<?=gettext("Clear command entry")?>">
					<i class="fa-solid fa-arrow-rotate-left icon-embed-btn" aria-hidden="true"></i><?=gettext("Clear"); ?>
				</button>
			</div>
		</div>
	</div>

<?php
	if (!empty($ulmsg)) {
		print_info_box($ulmsg, 'success', false);
	}
?>
	<div class="fs-cmd-grid">
		<div class="panel panel-default fs-cmd-card">
			<div class="panel-heading"><h2 class="panel-title"><i class="fa-solid fa-download" aria-hidden="true"></i><?=gettext('Download file')?></h2></div>
			<div class="fs-cmd-body">
				<div>
					<label class="form-label" for="dlPath"><?=gettext('File path')?></label>
					<input name="dlPath" type="text" id="dlPath" placeholder="<?=gettext('File to download')?>" class="form-control fs-mono" value="<?=htmlspecialchars($_REQUEST['dlPath'] ?? '');?>"/>
					<div class="form-text"><?=htmlspecialchars(sprintf(gettext('Only regular files in %s can be downloaded.'), ($diag_tmp !== false) ? $diag_tmp : g_get('tmp_path')))?></div>
				</div>
				<div class="fs-cmd-actions">
					<button name="submit" type="submit" class="btn btn-outline-secondary" id="download" value="DOWNLOAD">
						<i class="fa-solid fa-download icon-embed-btn" aria-hidden="true"></i><?=gettext("Download")?>
					</button>
				</div>
			</div>
		</div>

		<div class="panel panel-default fs-cmd-card">
			<div class="panel-heading"><h2 class="panel-title"><i class="fa-solid fa-upload" aria-hidden="true"></i><?=gettext('Upload file')?></h2></div>
			<div class="fs-cmd-body">
				<div>
					<label class="form-label" for="ulfile"><?=gettext('File')?></label>
					<input name="ulfile" type="file" class="form-control" id="ulfile" />
					<div class="form-text"><?=htmlspecialchars(sprintf(gettext('Saved to %s, up to 32 MiB.'), ($diag_tmp !== false) ? $diag_tmp : g_get('tmp_path')))?></div>
				</div>
				<div class="fs-cmd-actions">
					<button name="submit" type="submit" class="btn btn-outline-secondary" id="upload" value="UPLOAD">
						<i class="fa-solid fa-upload icon-embed-btn" aria-hidden="true"></i><?=gettext("Upload")?>
					</button>
				</div>
			</div>
		</div>
	</div>
<?php

	// Experimental version. Writes the user's php code to a file and executes it via a new instance of PHP
	// This is intended to prevent bad code from breaking the GUI
	if (($_POST['submit'] ?? '') == "EXECPHP" && !isBlank($_POST['txtPHPCommand'] ?? '')) {

		safe_mkdir(g_get('tmp_path_user_code'));     //create if doesn't exist
		$tmpfile = tempnam(g_get('tmp_path_user_code'), "");
		$phpcode = <<<END_FILE
<?php
require_once("/etc/inc/config.inc");
require_once("/etc/inc/functions.inc");

// USER CODE STARTS HERE:

%s
?>
END_FILE;
		$lineno_correction = 6;  // line numbering correction, this should be the number of lines added above, BEFORE the user's code

		file_put_contents($tmpfile, sprintf($phpcode, $_POST['txtPHPCommand']));

		$output = $matches = array();
		$retval = 0;
		exec("/usr/local/bin/php -d zend.exception_ignore_args=0 -d log_errors=off {$tmpfile}", $output, $retval);

		puts('<div class="panel panel-default fs-cmd-output"><div class="panel-heading"><h2 class="panel-title">' . gettext('PHP response') . '</h2>'
		    . '<button type="button" class="btn btn-sm btn-outline-secondary" data-fs-copy="#php-output"><i class="fa-regular fa-copy icon-embed-btn" aria-hidden="true"></i>' . gettext('Copy') . '</button></div>');

		// Help user to find bad code line, if it gave an error
		$errmsg_found = preg_match("`(error|warning).*:.* (?:in|File:) {$tmpfile}(?:\(| on line |, Line: )(\d+)(?:, Message:|\).* eval\(\)'d code|$)`i", implode(",", $output), $matches);
		if ($retval || $errmsg_found) {
			/* Trap failed code - test both retval and output message */
			if ($matches[2] > $lineno_correction) {
				$errline = (int)$matches[2] - $lineno_correction;
				$errtext = sprintf(gettext('Line %s appears to have generated an error or warning and has been highlighted. The full response is below.'), $errline);
			} else {
				$errline = -1;
				$errtext = gettext('The code appears to have generated an error, but the line responsible cannot be identified. The full response is below.');
			}
			$errtext .= '<br/>' . sprintf(gettext('Note that the line number in the full PHP response will be %s lines too large. Nested code and eval() errors may incorrectly point to "line 1".'), $lineno_correction);
			$syntax_output = array();
			$html = "";
			exec("/usr/local/bin/php -s -d zend.exception_ignore_args=0 -d log_errors=off {$tmpfile}", $syntax_output);

			/* Remove lines with automatically added code */
			$syntax_output = array_slice($syntax_output, $lineno_correction, (count($syntax_output) - ($lineno_correction + 1)));

			$margin_layout = '%3s %' . strlen(count($syntax_output)) . 'd:';
			for ($lineno = 1; $lineno < (count($syntax_output) + 1); $lineno++) {
				$margin = str_replace(' ', '&nbsp;', sprintf($margin_layout, ($lineno == $errline ? '&gt;&gt;&gt;' : ''), $lineno));
				$html .= "<span class='fs-cmd-margin'>{$margin}</span>&nbsp;&nbsp;{$syntax_output[$lineno - 1]}<br/>\n";
			}
			print_info_box($errtext, 'danger');
			print "<p class='fs-cmd-errlabel'>" . gettext("Error locator:") . "</p>\n";
			print "<div id='errdiv' class='fs-cmd-errlines'>\n";
			print $html . "\n</div>\n";
		}

		$output = implode("\n", $output);
		print('<pre class="fs-console" id="php-output">' . htmlspecialchars($output) . "</pre>");

//		echo eval($_POST['txtPHPCommand']);

		puts("</div>");

		unlink($tmpfile);
?>
<script type="text/javascript">
//<![CDATA[
	events.push(function() {
		// scroll error locator if needed (does nothing if no error)
		$('#errdiv').scrollTop(<?=max(($errline ?? 0) - ($lineno_correction - 3.5), 0);?> * parseFloat($('#errdiv').css('line-height')));

		// Scroll to the bottom of the page to more easily see the results of a PHP exec command
		$("html, body").animate({ scrollTop: $(document).height() }, 1000);
	});
//]]>
</script>
<?php
}
?>
	<div class="panel panel-default fs-danger-card fs-danger-card--wide fs-cmd-card">
		<div class="panel-heading"><h2 class="panel-title"><i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i><?=gettext('Execute PHP commands')?></h2></div>
		<div class="fs-cmd-body">
			<label class="visually-hidden" for="txtPHPCommand"><?=gettext('PHP code')?></label>
			<textarea id="txtPHPCommand" placeholder="<?=gettext('Command')?>" name="txtPHPCommand" rows="9" cols="80" class="form-control fs-mono" spellcheck="false"><?=htmlspecialchars($_POST['txtPHPCommand'] ?? '')?></textarea>
			<div class="fs-cmd-actions">
				<button name="submit" type="submit" class="btn btn-primary" value="EXECPHP" title="<?=gettext("Execute this PHP Code")?>" data-fs-busy="true">
					<i class="fa-solid fa-bolt icon-embed-btn" aria-hidden="true"></i><?=gettext("Execute")?>
				</button>
				<span class="fs-muted small"><?=gettext("Example"); ?>: <code>print("Hello World!");</code></span>
			</div>
		</div>
	</div>
</form>

<?php if (in_array($_POST['submit'] ?? '', array('EXEC', 'EXECPHP', 'UPLOAD'), true)): ?>
<script type="text/javascript">
//<![CDATA[
	/* Refreshing this page, or going back to it, must not run the command again. */
	if (window.history.replaceState) {
		window.history.replaceState(null, '', window.location.pathname);
	}
//]]>
</script>
<?php endif;
include("foot.inc");
