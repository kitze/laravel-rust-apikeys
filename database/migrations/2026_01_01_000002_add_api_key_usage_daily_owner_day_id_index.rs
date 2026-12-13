use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("api_key_usage_daily", |table| {
            table
                .index(["owner_id", "day", "id"])
                .name("api_key_usage_daily_owner_day_id_index");
        })
        .await
}
