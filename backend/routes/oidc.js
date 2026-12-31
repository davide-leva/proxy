import express from "express";
import db from "../db.js";
import { prepareConfig, publicConfig, readSecret } from "../internal/oidc/config.js";
import { finish, start } from "../internal/oidc/flow.js";
import { loadConfig, resolveUser, saveConfig } from "../internal/oidc/store.js";
import internalToken from "../internal/token.js";
import { getPrivateKey } from "../lib/config.js";
import errs from "../lib/error.js";
import jwtdecode from "../lib/express/jwt-decode.js";
import createRateLimiter from "../lib/express/rate-limit.js";
import apiValidator from "../lib/validator/api.js";
import { getValidationSchema } from "../schema/index.js";

const router = express.Router();
const limit = createRateLimiter({
	windowMs: 60000,
	max: 60,
	skipSuccessfulRequests: false,
	message: "Too many sign-in requests",
});

router.get("/status", async (_, res) => {
	const config = await loadConfig(db());
	res.json({
		provider_name: config.enabled ? (config.provider_name ?? "") : "",
		enabled: config.enabled,
		origin: config.enabled ? config.origin : "",
	});
});

router.get("/config", jwtdecode(), async (_, res) => {
	await res.locals.access.can("settings:get", "oidc");
	res.json(publicConfig(await loadConfig(db())));
});

router.put("/config", jwtdecode(), async (req, res) => {
	await res.locals.access.can("settings:update", "oidc");
	const previous = await loadConfig(db());
	let config;
	try {
		const input = await apiValidator(getValidationSchema("/oidc/config", "put"), req.body);
		config = prepareConfig(input, previous, getPrivateKey());
	} catch {
		// Validation errors can include the original request in debug mode.
		throw new errs.ValidationError("Invalid OIDC configuration");
	}
	await saveConfig(db(), config);
	res.json(publicConfig(config));
});

router.post(["/start", "/finish"], limit, async (req, res) => {
	try {
		const config = await loadConfig(db());
		if (!config.enabled || req.get("origin") !== config.origin) throw new Error("Invalid origin");
		const secret = readSecret(config, getPrivateKey());
		if (req.path === "/start") return res.json(await start(config, secret));
		const payload = await apiValidator(getValidationSchema("/oidc/finish", "post"), req.body);
		const identity = await finish(config, secret, payload);
		const user = await resolveUser(db(), identity, config.revision);
		res.json(await internalToken.completeLogin(user));
	} catch {
		// Keep provider responses, tokens and local account status private.
		throw new errs.AuthError("OIDC sign-in failed");
	}
});

export default router;
