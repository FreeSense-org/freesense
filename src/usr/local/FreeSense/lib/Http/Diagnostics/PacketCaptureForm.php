<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Network\Diagnostics\Capture\CaptureFilter;
use FreeSense\Network\Diagnostics\Capture\PacketCapture;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * Diagnostics > Packet Capture (pinned diag_packet_capture.php): Start, Stop and Clear captures; viewing and downloading are
 * reads of PacketCapturePage. Every operation needs the write grant: captured packets are as sensitive as the traffic
 * itself. No configuration is changed.
 */
enum PacketCaptureForm: string implements SystemCommand {
	case Start = 'startPacketCapture';
	case Stop = 'stopPacketCapture';
	case Clear = 'clearPacketCapture';

	public const string PAGE = '/diagnostics/packet-capture';

	public function path(): string {
		return '/api/v1' . self::PAGE . '/' . match ($this) { self::Start => 'start', self::Stop => 'stop', self::Clear => 'clear' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::RunPacketCapture;
	}

	/** The values the page starts with (the pinned defaults). */
	public static function defaults(): array {
		$values = ['interface' => '', 'filter' => 'custom', 'count' => PacketCapture::DEFAULT_COUNT, 'length' => 0,
			'duration' => PacketCapture::DEFAULT_SECONDS, 'size' => PacketCapture::MAX_MEGABYTES, 'promiscuous' => true,
			'viewdetail' => 'normal', 'viewtype' => 'default', 'lookup' => false, 'tagged_taglevel' => ''];
		foreach (['untagged', 'tagged'] as $section) {
			$values[$section . '_section_match'] = 'any';
			foreach (CaptureFilter::TYPES as $type) {
				if ($type === 'tag' && $section === 'untagged') continue;
				$values[$section . '_' . $type . '_match'] = $type === 'ipaddress' ? 'all' : 'any';
				$values[$section . '_' . $type] = '';
			}
		}
		return $values;
	}

	/** @return array{0:array<string,mixed>,1:array<string,array<string,string>>} fields and choice labels */
	private function startFields(?DOMDocument $document, ?PacketCapture $capture): array {
		$interfaces = $document === null ? [] : ($capture ?? new PacketCapture())->interfaces($document);
		$labels = ['interface' => $interfaces, 'filter' => CaptureFilter::PRESETS, 'viewdetail' => PacketCapture::DETAILS, 'viewtype' => PacketCapture::TYPES];
		$enum = static fn(string $label, array $choices, array $more = []): array => ['type' => 'enum', 'required' => true, 'label' => $label,
			'choices' => array_map('strval', array_keys($choices)) ?: ['']] + $more;
		$fields = [
			'interface' => $enum('Interface', $interfaces),
			'filter' => $enum('Filter preset', CaptureFilter::PRESETS),
			'count' => ['type' => 'integer', 'required' => true, 'label' => 'Packet Count', 'min' => 0, 'max' => 100000000],
			'length' => ['type' => 'integer', 'required' => true, 'label' => 'Packet Length', 'min' => 0, 'max' => 262144],
			'duration' => ['type' => 'integer', 'required' => true, 'label' => 'Maximum duration (seconds)', 'min' => 1, 'max' => PacketCapture::MAX_SECONDS],
			'size' => ['type' => 'integer', 'required' => true, 'label' => 'Maximum file size (MiB)', 'min' => 1, 'max' => PacketCapture::MAX_MEGABYTES],
			'promiscuous' => ['type' => 'boolean', 'required' => true, 'label' => 'Capture all traffic seen by the interface'],
		];
		$typeLabels = ['tag' => 'VLAN tag', 'ipaddress' => 'Host IP address or subnet', 'macaddress' => 'Host MAC address', 'ethertype' => 'Ethertype',
			'protocol' => 'Protocol', 'port' => 'Port number'];
		foreach (['untagged' => 'Untagged', 'tagged' => 'Tagged'] as $section => $title) {
			$fields[$section . '_section_match'] = $enum("$title packets", CaptureFilter::SECTION_MATCHES);
			$labels[$section . '_section_match'] = CaptureFilter::SECTION_MATCHES;
			if ($section === 'tagged') {
				$fields['tagged_taglevel'] = ['type' => 'string', 'required' => true, 'label' => 'Level', 'maxBytes' => 1];
			}
			foreach (CaptureFilter::TYPES as $type) {
				if ($type === 'tag' && $section === 'untagged') continue;
				$matches = in_array($type, ['ipaddress', 'macaddress', 'port'], true) ? CaptureFilter::LIST_MATCHES : CaptureFilter::VALUE_MATCHES;
				if ($type === 'ethertype') $matches += CaptureFilter::ETHERTYPE_PRESETS;
				if ($type === 'protocol') $matches += CaptureFilter::PROTOCOL_PRESETS;
				$name = $section . '_' . $type;
				$fields[$name . '_match'] = $enum($typeLabels[$type] . ' match', $matches);
				$fields[$name] = ['type' => 'string', 'required' => true, 'label' => $typeLabels[$type], 'maxBytes' => 512];
				$labels[$name . '_match'] = $matches;
			}
		}
		return [$fields, $labels];
	}

	public function schema(?DOMDocument $document = null, ?PacketCapture $capture = null): array {
		$labels = [];
		$fields = [];
		if ($this === self::Start) {
			[$fields, $labels] = $this->startFields($document, $capture);
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields] + ($labels === [] ? [] : ['choiceLabels' => $labels]);
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?PacketCapture $capture = null): array {
		$capture ??= new PacketCapture();
		$document = $store->withLockedDocument(static function (DOMDocument $document) use ($authorize): DOMDocument {
			$authorize($document);
			return $document;
		});
		try {
			switch ($this) {
				case self::Start:
					$capture->start($document, $values);
					return ['message' => 'Packet capture started.'] + $capture->status();
				case self::Stop:
					$capture->stop();
					return ['message' => 'Packet capture stopped.'] + $capture->status();
				case self::View:
					return $capture->view($values['viewdetail'], $values['viewtype'], $values['lookup']);
				case self::Clear:
					$capture->clear();
					return ['message' => 'The stored packet capture was removed.'] + $capture->status();
			}
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema($document, $capture)['fields'], 'Check the capture options.');
		} catch (RuntimeException $error) {
			throw new FormError(503, 'capture_failed', $error->getMessage());
		}
	}
}
