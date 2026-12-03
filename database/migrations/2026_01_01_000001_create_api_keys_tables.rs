use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("api_keys", |table| {
            table.id();
            table.string("owner_id").index();
            table.string("name");
            table.string("prefix").length(32);
            table.string("start").length(32);
            table.string("key_hash").length(64).unique();
            table.boolean("enabled").default(true);
            table.integer("rate_limit_max").nullable();
            table.integer("rate_limit_window_secs").nullable();
            table.big_integer("request_count").default(0);
            table.timestamp("last_request_at").nullable();
            table.timestamp("expires_at").nullable().index();
            table.json("scopes").default("[]");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("api_key_usage_daily", |table| {
            table.id();
            table.string("owner_id");
            table.big_integer("api_key_id").default(0);
            table.string("day").length(10);
            table.string("transport").length(32);
            table.string("operation").length(128);
            table.big_integer("requests").default(0);

            table
                .unique(["owner_id", "api_key_id", "day", "transport", "operation"])
                .name("api_key_usage_daily_bucket_unique");
        })
        .await
}
