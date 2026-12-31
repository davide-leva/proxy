export async function up(knex) {
	await knex.schema.createTable("oidc_config", (table) => {
		table.integer("id").primary();
		table.text("config").notNullable();
	});
	await knex.schema.createTable("oidc_identity", (table) => {
		table.string("provider", 64).notNullable();
		table.string("subject", 64).notNullable();
		table.integer("user_id").notNullable();
		table.primary(["provider", "subject"]);
		table.unique(["provider", "user_id"]);
	});
}

export async function down(knex) {
	await knex.schema.dropTable("oidc_identity");
	await knex.schema.dropTable("oidc_config");
}
