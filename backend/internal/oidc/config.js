import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, randomUUID } from "node:crypto";

export function publicConfig(config) {
	const { enabled = false, issuer = "", client_id = "", origin = "", secret } = config;
	return {
		provider_name: config.provider_name ?? "",
		enabled,
		issuer,
		client_id,
		origin,
		has_secret: Boolean(secret),
	};
}

function httpsUrl(value) {
	const url = new URL(value);
	if (url.protocol !== "https:" || url.username || url.password || /[?#]/.test(value)) {
		throw new Error("Invalid OIDC URL");
	}
	return url;
}

// Bind the stored secret to its intended provider and client, even across config edits.
function key(config, privateKey) {
	return hkdfSync("sha256", privateKey, "npm-oidc", JSON.stringify([config.issuer, config.client_id]), 32);
}

export function prepareConfig(input, previous, privateKey) {
	const { enabled, issuer, client_id, origin, client_secret } = input;
	const provider_name = (input.provider_name ?? previous.provider_name ?? "").trim();
	const config = { provider_name, enabled, issuer, client_id, origin, revision: randomUUID() };
	if (issuer && httpsUrl(issuer).href !== issuer && httpsUrl(issuer).origin !== issuer) {
		throw new Error("Invalid issuer");
	}
	if (origin && httpsUrl(origin).origin !== origin) {
		throw new Error("Invalid application origin");
	}
	if (client_secret) {
		const iv = randomBytes(12);
		const cipher = createCipheriv("aes-256-gcm", key(config, privateKey), iv);
		const encrypted = Buffer.concat([cipher.update(client_secret, "utf8"), cipher.final()]);
		config.secret = Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString("base64");
	} else if (issuer === previous.issuer && client_id === previous.client_id) {
		config.secret = previous.secret;
	}
	if (enabled && !(issuer && client_id.trim() && origin && config.secret)) {
		throw new Error("Incomplete OIDC configuration");
	}
	return config;
}

export function readSecret(config, privateKey) {
	const bytes = Buffer.from(config.secret, "base64");
	const cipher = createDecipheriv("aes-256-gcm", key(config, privateKey), bytes.subarray(0, 12));
	cipher.setAuthTag(bytes.subarray(12, 28));
	return Buffer.concat([cipher.update(bytes.subarray(28)), cipher.final()]).toString("utf8");
}
