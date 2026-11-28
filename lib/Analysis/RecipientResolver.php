<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Analysis;

use OCA\ZerkMailShield\Mail\Address;
use OCA\ZerkMailShield\Mail\AddressParser;
use OCA\ZerkMailShield\Mail\ParsedMessage;

/**
 * Finds which of our aliases a message was delivered to.
 *
 * One shared mailbox receives the mail of several aliases. Rules:
 *  1. If an envelope header (X-Original-To, Delivered-To…) names an alias other than the
 *     mailbox's own address, that copy belongs to that alias only. This avoids filing the
 *     same mail twice when the provider delivers one copy per alias.
 *  2. Otherwise visible recipients (To, Cc) and "Received: … for <x>" (Bcc) are used.
 *  3. The mailbox's own address is only kept when nothing more specific matched, or when it
 *     is an explicit To/Cc recipient: Delivered-To usually carries it for every message.
 */
final class RecipientResolver {
	private const ENVELOPE_HEADERS = ['x-original-to', 'envelope-to', 'x-envelope-to', 'x-rcpt-to', 'delivered-to', 'x-forwarded-to'];

	/** @var array<string, true> */
	private array $aliases = [];
	private string $mainAddress;

	/**
	 * @param list<string> $aliases our alias addresses (any case, sub-addressing ignored)
	 * @param string $mainAddress login address of the shared mailbox
	 */
	public function __construct(array $aliases, string $mainAddress = '') {
		foreach ($aliases as $a) {
			$this->aliases[Address::canonicalize($a)] = true;
		}
		$this->mainAddress = Address::canonicalize($mainAddress);
	}

	/**
	 * @return list<string> matched aliases (canonical form), most relevant first
	 */
	public function resolve(ParsedMessage $message): array {
		$envelope = [];
		foreach (self::ENVELOPE_HEADERS as $h) {
			foreach ($message->rawHeaders($h) as $raw) {
				foreach (AddressParser::parse($raw) as $a) {
					$this->collect($envelope, $a->email);
				}
			}
		}
		$specificEnvelope = array_values(array_filter($envelope, fn (string $a) => $a !== $this->mainAddress));
		if ($specificEnvelope !== []) {
			return $specificEnvelope;
		}

		$visible = [];
		foreach (['to', 'cc'] as $h) {
			foreach ($message->addresses($h) as $a) {
				$this->collect($visible, $a->email);
			}
		}
		$received = [];
		foreach ($message->rawHeaders('received') as $raw) {
			if (preg_match_all('/\bfor\s+<?([^\s<>;]+@[^\s<>;]+?)>?(?:;|\s|$)/i', $raw, $m)) {
				foreach ($m[1] as $email) {
					$this->collect($received, $email);
				}
			}
		}

		$found = $visible;
		foreach ($received as $a) {
			if (!in_array($a, $found, true)) {
				$found[] = $a;
			}
		}
		$mainVisible = in_array($this->mainAddress, $visible, true);
		$specific = array_values(array_filter($found, fn (string $a) => $a !== $this->mainAddress));
		if ($specific !== []) {
			return $mainVisible ? array_merge($specific, [$this->mainAddress]) : $specific;
		}
		if ($found !== [] || $envelope !== []) {
			return isset($this->aliases[$this->mainAddress]) ? [$this->mainAddress] : [];
		}
		return [];
	}

	/** @param list<string> $list */
	private function collect(array &$list, string $email): void {
		$c = Address::canonicalize($email);
		if (isset($this->aliases[$c]) && !in_array($c, $list, true)) {
			$list[] = $c;
		}
	}
}
