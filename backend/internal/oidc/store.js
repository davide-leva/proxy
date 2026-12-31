export async function loadConfig(db) {
	const row = await db("oidc_config").where({ id: 1 }).first();
	return row ? JSON.parse(row.config) : { enabled: false };
}

export async function saveConfig(db, config) {
	await db("oidc_config")
		.insert({ id: 1, config: JSON.stringify(config) })
		.onConflict("id")
		.merge();
}

// A verified address can link an active account once. Neither reassignment of the
// email nor a change of subject may transfer an existing link to another user.
export async function resolveUser(db, { email, provider, subject }, revision) {
	return db.transaction(async (trx) => {
		const config = await loadConfig(trx);
		if (!config.enabled || config.revision !== revision) throw new Error("OIDC settings changed");
		const users = await trx("user").select("id", "email").where({ email, is_disabled: 0, is_deleted: 0 }).limit(2);
		if (users.length !== 1 || users[0].email.toLowerCase() !== email) throw new Error("No matching user");
		const user = users[0];
		const link = { provider, subject, user_id: user.id };
		if (!(await trx("oidc_identity").where(link).first())) {
			// Unique constraints enforce both directions, including concurrent first logins.
			await trx("oidc_identity").insert(link);
		}
		return user;
	});
}
