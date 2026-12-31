import { createHash } from "node:crypto";
import * as oidc from "openid-client";

const lifetime = 5 * 60 * 1000;
const pending = new Map();
let discovery;

async function provider(config, secret) {
	if (discovery?.revision === config.revision && discovery.expires > Date.now()) {
		return discovery.promise;
	}
	const promise = oidc.discovery(new URL(config.issuer), config.client_id, secret, oidc.ClientSecretBasic(), {
		timeout: 10,
		execute: [oidc.enableNonRepudiationChecks],
	});
	discovery = { revision: config.revision, expires: Date.now() + lifetime, promise };
	try {
		return await promise;
	} catch (error) {
		if (discovery.promise === promise) discovery = undefined;
		throw error;
	}
}

export async function start(config, secret) {
	if (!config.enabled) throw new Error("OIDC disabled");
	const client = await provider(config, secret);
	const handle = oidc.randomState();
	const verifier = oidc.randomPKCECodeVerifier();
	const state = oidc.randomState();
	const nonce = oidc.randomNonce();
	const url = oidc.buildAuthorizationUrl(client, {
		redirect_uri: `${config.origin}/login`,
		response_type: "code",
		scope: "openid email",
		state,
		nonce,
		code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
		code_challenge_method: "S256",
	});
	if (url.protocol !== "https:") throw new Error("Invalid authorization endpoint");

	// The separate handle stays in the initiating tab, never in the provider URL.
	for (const [id, entry] of pending) {
		if (entry.expires <= Date.now()) pending.delete(id);
	}
	if (pending.size >= 1000) pending.delete(pending.keys().next().value);
	pending.set(handle, { state, nonce, verifier, revision: config.revision, expires: Date.now() + lifetime });
	return { handle, url: url.href };
}

function digest(value) {
	return createHash("sha256").update(value).digest("hex");
}

export async function finish(config, secret, { handle, query }) {
	const entry = pending.get(handle);
	pending.delete(handle);
	if (!config.enabled || !entry || entry.expires <= Date.now() || entry.revision !== config.revision) {
		throw new Error("Invalid OIDC transaction");
	}
	const callback = new URL("/login", config.origin);
	callback.search = query;
	const client = await provider(config, secret);
	const tokens = await oidc.authorizationCodeGrant(client, callback, {
		expectedState: entry.state,
		expectedNonce: entry.nonce,
		pkceCodeVerifier: entry.verifier,
	});
	const claims = tokens.claims();
	if (!claims?.sub || (claims.azp !== undefined && claims.azp !== config.client_id)) {
		throw new Error("Invalid OIDC subject");
	}
	const profile =
		claims.email === undefined || claims.email_verified === undefined
			? await oidc.fetchUserInfo(client, tokens.access_token, claims.sub)
			: claims;
	if (profile.email_verified !== true || typeof profile.email !== "string" || !profile.email.trim()) {
		throw new Error("Verified email required");
	}
	return {
		email: profile.email.trim().toLowerCase(),
		provider: digest(JSON.stringify([config.issuer, config.client_id])),
		subject: digest(claims.sub),
	};
}
