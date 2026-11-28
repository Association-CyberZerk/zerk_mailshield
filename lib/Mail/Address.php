<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Mail;

final class Address {
	public function __construct(
		public readonly string $name,
		public readonly string $email,
	) {
	}

	public function domain(): string {
		$at = strrpos($this->email, '@');
		return $at === false ? '' : strtolower(substr($this->email, $at + 1));
	}

	/** Address without "+tag" sub-addressing, lower-cased. */
	public function canonical(): string {
		return self::canonicalize($this->email);
	}

	public static function canonicalize(string $email): string {
		$email = strtolower(trim($email));
		$at = strrpos($email, '@');
		if ($at === false) {
			return $email;
		}
		$local = substr($email, 0, $at);
		$plus = strpos($local, '+');
		if ($plus !== false) {
			$local = substr($local, 0, $plus);
		}
		return $local . substr($email, $at);
	}

	public function __toString(): string {
		return $this->name !== '' ? sprintf('%s <%s>', $this->name, $this->email) : $this->email;
	}
}
