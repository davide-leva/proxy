import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { it } from "node:test";
import jwt from "jsonwebtoken";
import knex from "knex";
import { prepareConfig, publicConfig, readSecret } from "../internal/oidc/config.js";
import { finish, start } from "../internal/oidc/flow.js";
import { loadConfig, resolveUser, saveConfig } from "../internal/oidc/store.js";
import { down, up } from "../migrations/20261231000000_oidc.js";

const input = {
	enabled: true,
	issuer: "https://id.example.org",
	origin: "https://admin.example.org",
	client_id: "panel",
	client_secret: randomUUID(),
};

it("trims and preserves the optional provider name for the login button", () => {
	const key = randomUUID();
	const original = prepareConfig(input, {}, key);
	assert.equal(publicConfig(original).provider_name, "");
	const named = prepareConfig({ ...input, provider_name: "  Authentik  " }, original, key);
	assert.equal(publicConfig(prepareConfig(input, named, key)).provider_name, "Authentik");
	assert.equal(publicConfig(prepareConfig({ ...input, provider_name: "" }, named, key)).provider_name, "");
});

it("keeps secrets private, preserves them for unchanged clients and requires HTTPS", () => {
	const key = randomUUID();
	const config = prepareConfig(input, {}, key);
	assert.ok(!JSON.stringify(config).includes(input.client_secret));
	assert.equal(publicConfig(config).has_secret, true);
	assert.equal(publicConfig(config).secret, undefined);
	const edit = { ...input, client_secret: "" };
	assert.equal(readSecret(prepareConfig(edit, config, key), key), input.client_secret);
	assert.throws(() => prepareConfig({ ...edit, issuer: "https://other.example.org" }, config, key));
	assert.throws(() => prepareConfig({ ...input, origin: "http://admin.example.org" }, {}, key));
	assert.throws(() => prepareConfig({ ...input, issuer: "http://id.example.org" }, {}, key));
	assert.throws(() => readSecret(config, randomUUID()));
});

it("persists configuration and binds one subject per active local account", async (t) => {
	const db = knex({ client: "better-sqlite3", connection: { filename: ":memory:" }, useNullAsDefault: true });
	t.after(() => db.destroy());
	await up(db);
	assert.equal((await loadConfig(db)).enabled, false);
	await saveConfig(db, { enabled: true, revision: "a" });
	await db.schema.createTable("user", (table) => {
		table.increments("id");
		table.string("email");
		table.integer("is_disabled").defaultTo(0);
		table.integer("is_deleted").defaultTo(0);
	});
	const identity = { email: "one@example.org", provider: "issuer", subject: "subject" };
	const login = (changes = {}) => resolveUser(db, { ...identity, ...changes }, "a");
	await assert.rejects(login());
	await db("user").insert([{ email: identity.email }, { email: "two@example.org" }]);
	assert.equal((await login()).id, 1);
	assert.equal((await login()).id, 1);
	await assert.rejects(login({ subject: "replacement" }));
	await assert.rejects(login({ email: "two@example.org" }));
	await db("user").where({ id: 1 }).update({ is_disabled: 1 });
	await assert.rejects(login());
	await db("user").where({ id: 1 }).update({ is_disabled: 0, is_deleted: 1 });
	await assert.rejects(login());
	await saveConfig(db, { enabled: false, revision: "b" });
	await assert.rejects(login({ email: "two@example.org", subject: "other" }));
	await down(db);
	assert.equal(await db.schema.hasTable("oidc_config"), false);
});

it("checks signed ID tokens, PKCE, nonce, state, email verification and single use", async (t) => {
	const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
	const config = { ...input, revision: randomUUID() };
	const { issuer, client_id, client_secret } = config;
	let params;
	let overrides = {};
	let signingKey = privateKey;
	t.mock.method(globalThis, "fetch", async (url, options) => {
		switch (new URL(url).pathname) {
			case "/.well-known/openid-configuration":
				return Response.json({
					issuer,
					authorization_endpoint: `${issuer}/authorize`,
					token_endpoint: `${issuer}/token`,
					jwks_uri: `${issuer}/keys`,
				});
			case "/keys":
				return Response.json({ keys: [publicKey.export({ format: "jwk" })] });
			case "/token": {
				const body = new URLSearchParams(options.body);
				assert.equal(body.get("redirect_uri"), `${input.origin}/login`);
				const challenge = createHash("sha256").update(body.get("code_verifier")).digest("base64url");
				assert.equal(challenge, params.get("code_challenge"));
				const claims = {
					iss: issuer,
					aud: client_id,
					sub: "local",
					nonce: params.get("nonce"),
					email: "One@example.org",
					email_verified: true,
					...overrides,
				};
				const idToken = jwt.sign(claims, signingKey, { algorithm: "RS256", expiresIn: "5m" });
				return Response.json({ token_type: "Bearer", access_token: randomUUID(), id_token: idToken });
			}
			default:
				throw new Error("Unexpected request");
		}
	});

	async function begin() {
		const { handle, url } = await start(config, client_secret);
		params = new URL(url).searchParams;
		assert.equal(params.get("code_challenge_method"), "S256");
		assert.ok(!url.includes(handle));
		return { handle, query: `?code=example&state=${params.get("state")}` };
	}
	const redeem = (data) => finish(config, client_secret, data);
	const first = await begin();
	assert.equal((await redeem(first)).email, "one@example.org");
	await assert.rejects(redeem(first));
	await assert.rejects(redeem({ ...(await begin()), query: "?code=example&state=wrong" }));
	for (overrides of [
		{ nonce: "wrong" },
		{ email_verified: false },
		{ aud: "wrong" },
		{ iss: "https://other.example.org" },
	]) {
		await assert.rejects(redeem(await begin()));
	}
	overrides = {};
	signingKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
	await assert.rejects(redeem(await begin()));
});
