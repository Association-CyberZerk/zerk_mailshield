<?php

declare(strict_types=1);

namespace OCA\ZerkMailShield\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\DB\Types;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

class Version1000Date20261201000000 extends SimpleMigrationStep {
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if (!$schema->hasTable('zms_messages')) {
			$t = $schema->createTable('zms_messages');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true, 'unsigned' => true]);
			$t->addColumn('message_id', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('uid_validity', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('src_uid', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('folder', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('uid', Types::BIGINT, ['notnull' => false]);
			$t->addColumn('subject', Types::STRING, ['notnull' => false, 'length' => 1000]);
			$t->addColumn('from_name', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('from_email', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('recipients', Types::STRING, ['notnull' => false, 'length' => 1000]);
			$t->addColumn('sent_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('processed_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('rescanned_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('size', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('score', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('verdict', Types::STRING, ['notnull' => true, 'length' => 16, 'default' => 'clean']);
			$t->addColumn('reasons', Types::TEXT, ['notnull' => false]);
			$t->addColumn('auth', Types::TEXT, ['notnull' => false]);
			$t->addColumn('links', Types::TEXT, ['notnull' => false]);
			$t->addColumn('links_total', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('attachments', Types::TEXT, ['notnull' => false]);
			$t->addColumn('scan_pending', Types::SMALLINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('is_newsletter', Types::SMALLINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('list_key', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('unsub', Types::TEXT, ['notnull' => false]);
			$t->addColumn('dmarc_kind', Types::STRING, ['notnull' => false, 'length' => 16]);
			$t->addColumn('overridden', Types::SMALLINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('trackers', Types::TEXT, ['notnull' => false]);
			$t->setPrimaryKey(['id']);
			$t->addIndex(['verdict'], 'zms_msg_verdict');
			$t->addIndex(['processed_at'], 'zms_msg_processed');
			$t->addIndex(['list_key'], 'zms_msg_list');
			$t->addIndex(['scan_pending'], 'zms_msg_pending');
			$t->addIndex(['message_id'], 'zms_msg_msgid');
		}

		if (!$schema->hasTable('zms_msg_rcpt')) {
			$t = $schema->createTable('zms_msg_rcpt');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true, 'unsigned' => true]);
			$t->addColumn('message_id', Types::BIGINT, ['notnull' => true, 'unsigned' => true]);
			$t->addColumn('alias', Types::STRING, ['notnull' => true, 'length' => 255]);
			$t->setPrimaryKey(['id']);
			$t->addIndex(['alias'], 'zms_rcpt_alias');
			$t->addIndex(['message_id'], 'zms_rcpt_msg');
		}

		if (!$schema->hasTable('zms_scans')) {
			$t = $schema->createTable('zms_scans');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true, 'unsigned' => true]);
			$t->addColumn('kind', Types::STRING, ['notnull' => true, 'length' => 8]);
			$t->addColumn('value', Types::TEXT, ['notnull' => true]);
			$t->addColumn('value_hash', Types::STRING, ['notnull' => true, 'length' => 64]);
			$t->addColumn('domain', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('verdict', Types::STRING, ['notnull' => true, 'length' => 16, 'default' => 'pending']);
			$t->addColumn('vt_verdict', Types::STRING, ['notnull' => false, 'length' => 16]);
			$t->addColumn('vt_malicious', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('vt_engines', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('vt_pending', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('vt_checked_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('ar_verdict', Types::STRING, ['notnull' => false, 'length' => 16]);
			$t->addColumn('ar_pending', Types::STRING, ['notnull' => false, 'length' => 64]);
			$t->addColumn('ar_permalink', Types::STRING, ['notnull' => false, 'length' => 512]);
			$t->addColumn('ar_checked_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('uh_verdict', Types::STRING, ['notnull' => false, 'length' => 16]);
			$t->addColumn('uh_checked_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('is_private', Types::SMALLINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('detail', Types::STRING, ['notnull' => false, 'length' => 512]);
			$t->addColumn('last_seen_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('created_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->setPrimaryKey(['id']);
			$t->addUniqueIndex(['kind', 'value_hash'], 'zms_scans_uniq');
			$t->addIndex(['verdict'], 'zms_scans_verdict');
		}

		if (!$schema->hasTable('zms_aliases')) {
			$t = $schema->createTable('zms_aliases');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true, 'unsigned' => true]);
			$t->addColumn('alias', Types::STRING, ['notnull' => true, 'length' => 255]);
			$t->addColumn('label', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('folder', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('user_ids', Types::STRING, ['notnull' => false, 'length' => 1000]);
			$t->setPrimaryKey(['id']);
			$t->addUniqueIndex(['alias'], 'zms_alias_uniq');
		}

		if (!$schema->hasTable('zms_dmarc')) {
			$t = $schema->createTable('zms_dmarc');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true, 'unsigned' => true]);
			$t->addColumn('message_db_id', Types::BIGINT, ['notnull' => false, 'unsigned' => true]);
			$t->addColumn('kind', Types::STRING, ['notnull' => true, 'length' => 16]);
			$t->addColumn('org', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('report_id', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('domain', Types::STRING, ['notnull' => false, 'length' => 255]);
			$t->addColumn('policy', Types::STRING, ['notnull' => false, 'length' => 32]);
			$t->addColumn('date_begin', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('date_end', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('total', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('passed', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('failing', Types::TEXT, ['notnull' => false]);
			$t->addColumn('created_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->setPrimaryKey(['id']);
			$t->addIndex(['date_end'], 'zms_dmarc_end');
		}

		if (!$schema->hasTable('zms_unsubs')) {
			$t = $schema->createTable('zms_unsubs');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true, 'unsigned' => true]);
			$t->addColumn('list_key', Types::STRING, ['notnull' => true, 'length' => 255]);
			$t->addColumn('alias', Types::STRING, ['notnull' => true, 'length' => 255, 'default' => '']);
			$t->addColumn('method', Types::STRING, ['notnull' => false, 'length' => 16]);
			$t->addColumn('status', Types::STRING, ['notnull' => true, 'length' => 16]);
			$t->addColumn('detail', Types::STRING, ['notnull' => false, 'length' => 512]);
			$t->addColumn('user_id', Types::STRING, ['notnull' => false, 'length' => 64]);
			$t->addColumn('created_at', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->setPrimaryKey(['id']);
			$t->addUniqueIndex(['list_key', 'alias'], 'zms_unsubs_uniq');
		}

		if (!$schema->hasTable('zms_quota')) {
			$t = $schema->createTable('zms_quota');
			$t->addColumn('id', Types::BIGINT, ['autoincrement' => true, 'notnull' => true, 'unsigned' => true]);
			$t->addColumn('provider', Types::STRING, ['notnull' => true, 'length' => 32]);
			$t->addColumn('day', Types::STRING, ['notnull' => true, 'length' => 10, 'default' => '']);
			$t->addColumn('day_count', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->addColumn('minute_start', Types::BIGINT, ['notnull' => true, 'default' => 0]);
			$t->addColumn('minute_count', Types::INTEGER, ['notnull' => true, 'default' => 0]);
			$t->setPrimaryKey(['id']);
			$t->addUniqueIndex(['provider'], 'zms_quota_provider');
		}

		return $schema;
	}
}
