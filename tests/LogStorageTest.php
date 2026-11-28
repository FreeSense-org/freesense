<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\FilterLog\FilterLog;
use FreeSense\Firewall\FilterLog\FilterLogRotation;
use FreeSense\Firewall\FilterLog\LogCompression;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Logs\LogStorageForm;
use FreeSense\System\PrivateServiceState;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function storageCheck(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
$draftDoc =
	ConfigurationDocument::parse(
	'<freesense format="2.0"><syslog><format>future-format</format><remoteserver>logs.example.test</remoteserver><reverse/></syslog></freesense>');
$initial = FilterLogRotation::draft($draftDoc);
$fields = ['logfilesize','rotatecount','logcompressiontype'];
$body = array_intersect_key($initial,array_flip([...$fields,'revision']));
storageCheck(FilterLogRotation::render($draftDoc) === "/var/log/filter.log root:wheel 600 7 500 * JC\n",'Existing native defaults');
$schema = (new LogStorageForm())->schema();
$parse = static fn(array $input): array => FormInput::read(['CONTENT_TYPE'=>'application/json'],$schema,json_encode($input,JSON_THROW_ON_ERROR));
foreach ([['logfilesize'=>99999],['logfilesize'=>2147483648],['rotatecount'=>-1],['rotatecount'=>100],['logcompressiontype'=>'lzma'],
	['format'=>'rfc5424'],['disablelocallogging'=>true]] as $bad) {
	try { $parse($bad+$body); throw new LogicException('Accepted an invalid storage option'); }
	catch (FormError $error) {storageCheck($error->status === 422,'Expected field rejection');}
}
$saved = FilterLogRotation::save($draftDoc,$parse(['logfilesize'=>100000,'rotatecount'=>99,'logcompressiontype'=>'gzip']+$body));
storageCheck(FilterLogRotation::render($draftDoc) === "/var/log/filter.log root:wheel 600 99 97 * ZC\n",'Saved size unit and compression');
$xml = $draftDoc->saveXML();
try { FilterLogRotation::save($draftDoc,$body); throw new LogicException('Accepted stale storage revision'); } catch (DomainException) {}
storageCheck($xml === $draftDoc->saveXML() && str_contains($xml,'future-format') && str_contains($xml,'logs.example.test')
	&& str_contains($xml,'<reverse/>'),'Unrelated syslog settings changed');
$section = $draftDoc->getElementsByTagName('syslog')->item(0)->appendChild($draftDoc->createElement('filter_settings'));
$section->appendChild($draftDoc->createElement('logfilesize','204800'));
$section->appendChild($draftDoc->createElement('rotatecount','0'));
storageCheck(FilterLogRotation::render($draftDoc) === "/var/log/filter.log root:wheel 600 0 200 * ZC\n"
	&& FilterLogRotation::draft($draftDoc)['revision'] !== $saved['revision'],'Explicit firewall overrides');
$unknown = ConfigurationDocument::parse('<freesense format="2.0"><syslog><rotatecount>17</rotatecount><logcompressiontype>future-codec</logcompressiontype></syslog></freesense>');
storageCheck(FilterLogRotation::retained($unknown) === 17,'An unknown future codec must not hide readable historical records');
try { FilterLogRotation::render($unknown); throw new LogicException('Replaced an unsupported codec'); } catch (InvalidArgumentException) {}
$dir = realpath(sys_get_temp_dir()) . '/fs12-log-storage-' . bin2hex(random_bytes(8));
$state = new PrivateServiceState($dir);
$line = "Nov 21 08:10:05 edge filterlog[12]: 3,,,12,em0,match,pass,in,4,0x00,,64,123,0,none,17,udp,28,192.0.2.2,192.0.2.1,43100,53,0\n";
try {
	FilterLogRotation::synchronize($draftDoc,$state);
	$policy = $dir . '/' . FilterLogRotation::RULE;
	storageCheck(file_get_contents($policy) === FilterLogRotation::render($draftDoc) && (fileperms($policy)&0777) === 0600,'Private atomic policy');
	$inode = fileinode($policy); FilterLogRotation::synchronize($draftDoc,$state);
	storageCheck(fileinode($policy) === $inode,'Unchanged rule should keep its inode');
	$path = "$dir/filter.log";
	file_put_contents($path,$line); chmod($path,0600);
	$slot = 0;
	foreach (LogCompression::cases() as $codec) {
		$name = $path . '.' . $slot . $codec->extension();
		if ($codec === LogCompression::Plain) file_put_contents($name,$line);
		else {
			$tool = $codec->decoder()[0];
			if (!is_executable($tool)) {
				if (PHP_OS_FAMILY === 'FreeBSD') throw new LogicException("Missing native codec {$codec->value}");
				continue;
			}
			$process = proc_open([$tool,'-c'],[0=>['pipe','r'],1=>['file',$name,'wb'],2=>['file','/dev/null','w']],$pipes);
			fwrite($pipes[0],$line); fclose($pipes[0]); storageCheck(proc_close($process) === 0,'Compression fixture');
		}
		chmod($name,0600); ++$slot;
	}
	$log = new FilterLog($path);
	storageCheck($log->summary([],99)['totals']['entries'] === $slot + 1 && $log->summary([],0)['totals']['entries'] === 1,'Combined supported codecs and zero retention');
	rename("$path.0.bz2","$path.0.gz");
	try { $log->summary([],99); throw new LogicException('Wrong archive format accepted'); } catch (RuntimeException) {}
	unlink($policy); symlink($path,$policy);
	try { FilterLogRotation::synchronize($draftDoc,$state); throw new LogicException('Followed foreign rotation rule'); } catch (RuntimeException) {}
	storageCheck(file_get_contents($path) === $line,'Foreign symlink target changed');
} finally {
	foreach (glob($dir.'/*') as $file) unlink($file);
	rmdir($dir);
}
// At boot /etc/rc.d/newsyslog creates the log files before any FreeSense service rendered a runtime rule. newsyslog aborts on a
// missing plain include, so every include of a shipped rotation file must be a glob.
foreach (glob(dirname(__DIR__).'/src/usr/local/etc/newsyslog.conf.d/*.conf') as $file) {
	preg_match_all('/^<include>\s+(\S+)/m', (string)file_get_contents($file), $includes);
	foreach ($includes[1] as $include) storageCheck(strpbrk(basename($include), '*?[') !== false, 'A plain include breaks log creation at boot: '.basename($file));
}
echo "Storage validation, defaults, inherited policy, private atomic rendering and bounded mixed archive readers passed ($slot codecs).\n";
