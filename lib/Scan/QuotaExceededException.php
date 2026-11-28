<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Scan;

/** The provider asked us to slow down (HTTP 429) or the local budget is spent. */
class QuotaExceededException extends ScannerException {
}
