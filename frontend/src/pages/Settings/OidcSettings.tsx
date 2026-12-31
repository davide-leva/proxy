import { type FormEvent, useEffect, useState } from "react";
import Alert from "react-bootstrap/Alert";
import * as api from "src/api/backend/base";
import { Button } from "src/components";
import { T } from "src/locale";

interface Config {
	providerName: string;
	enabled: boolean;
	issuer: string;
	clientId: string;
	origin: string;
	hasSecret: boolean;
}

const url = "/oidc/config";

export default function OidcSettings() {
	const [saved, setSaved] = useState<Config>();
	const [config, setConfig] = useState<Config>();
	const [secret, setSecret] = useState("");
	const [busy, setBusy] = useState(false);
	const [message, setMessage] = useState("");

	useEffect(() => {
		api.get({ url })
			.then((value: Config) => {
				setSaved(value);
				setConfig({ ...value, origin: value.origin || window.location.origin });
			})
			.catch(() => setMessage("oidc.load-error"));
	}, []);

	if (!config)
		return <div className="card-body">{message ? <T id={message} /> : <div className="spinner-border" />}</div>;

	const canReuse = saved?.hasSecret && config.issuer === saved.issuer && config.clientId === saved.clientId;

	const submit = async (event: FormEvent) => {
		event.preventDefault();
		setBusy(true);
		setMessage("");
		const { enabled, issuer, origin, clientId } = config;
		try {
			const value: Config = await api.put({
				url,
				data: {
					enabled,
					issuer: issuer.trim(),
					origin: origin.trim().replace(/\/$/, ""),
					clientId: clientId.trim(),
					clientSecret: secret,
					providerName: config.providerName.trim(),
				},
			});
			setSecret("");
			setConfig(value);
			setSaved(value);
			setMessage("oidc.saved");
		} catch {
			setMessage("oidc.save-error");
		} finally {
			setBusy(false);
		}
	};

	return (
		<form onSubmit={submit} onChange={() => setMessage("")}>
			<fieldset disabled={busy} className="card-body">
				<h3>
					<T id="oidc.title" />
				</h3>
				<p className="text-secondary">
					<T id="oidc.help" />
				</p>
				<label className="form-check form-switch mb-3">
					<input
						type="checkbox"
						className="form-check-input"
						checked={config.enabled}
						onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
					/>
					<span className="form-check-label">
						<T id="oidc.enable" />
					</span>
				</label>
				<label className="form-label mb-3">
					<T id="oidc.provider-name" />
					<input
						type="text"
						className="form-control mt-1"
						value={config.providerName}
						maxLength={64}
						onChange={(e) => setConfig({ ...config, providerName: e.target.value })}
					/>
					<span className="form-hint">
						<T id="oidc.sign-in" data={{ provider: config.providerName.trim() || "OpenID Connect" }} />
					</span>
				</label>
				{(["issuer", "clientId", "origin"] as const).map((field) => (
					<label className="form-label mb-3" key={field}>
						<T id={`oidc.${field}`} />
						<input
							type={field === "clientId" ? "text" : "url"}
							className="form-control mt-1"
							value={config[field]}
							required={config.enabled}
							maxLength={field === "clientId" ? 512 : 2048}
							onChange={(e) => setConfig({ ...config, [field]: e.target.value })}
						/>
					</label>
				))}
				<label className="form-label mb-3">
					<T id="oidc.secret" />
					<input
						type="password"
						autoComplete="new-password"
						className="form-control mt-1"
						value={secret}
						required={config.enabled && !canReuse}
						maxLength={4096}
						onChange={(e) => setSecret(e.target.value)}
					/>
					{canReuse && (
						<span className="form-hint">
							<T id="oidc.keep" />
						</span>
					)}
				</label>
				<div className="mb-3">
					<T id="oidc.redirect" /> <code>{config.origin.trim().replace(/\/$/, "")}/login</code>
				</div>
				{message && (
					<Alert variant={message === "oidc.saved" ? "success" : "danger"}>
						<T id={message} />
					</Alert>
				)}
			</fieldset>
			<div className="card-footer bg-transparent text-end">
				<Button type="submit" className="bg-teal" actionType="primary" disabled={busy} isLoading={busy}>
					<T id="save" />
				</Button>
			</div>
		</form>
	);
}
