import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import Alert from "react-bootstrap/Alert";
import * as api from "src/api/backend/base";
import { Button } from "src/components";
import { useAuthState } from "src/context";
import { T } from "src/locale";

const storageKey = "npm.oidc";

export default function OidcLogin() {
	const { acceptLogin } = useAuthState();
	const [busy, setBusy] = useState(false);
	const [failed, setFailed] = useState(false);
	const { data } = useQuery<{ enabled: boolean; origin: string; providerName: string }>({
		queryKey: ["oidc-status"],
		queryFn: () => api.get({ url: "/oidc/status" }),
		retry: false,
	});

	useEffect(() => {
		const { pathname, search } = window.location;
		const params = new URLSearchParams(search);
		if (pathname !== "/login" || !(params.has("code") || params.has("error"))) return;
		window.history.replaceState(null, "", "/login");
		const handle = sessionStorage.getItem(storageKey);
		sessionStorage.removeItem(storageKey);
		if (!handle || params.has("error")) {
			setFailed(true);
			return;
		}
		setBusy(true);
		api.post({ url: "/oidc/finish", data: { handle, query: search }, noAuth: true })
			.then(acceptLogin)
			.catch(() => setFailed(true))
			.finally(() => setBusy(false));
	}, [acceptLogin]);

	const signIn = async () => {
		setBusy(true);
		setFailed(false);
		try {
			const { handle, url } = await api.post({ url: "/oidc/start", data: {}, noAuth: true });
			sessionStorage.setItem(storageKey, handle);
			window.location.assign(url);
		} catch {
			setFailed(true);
			setBusy(false);
		}
	};

	return (
		<>
			{failed && (
				<Alert className="mt-3" variant="danger">
					<T id="oidc.failed" />
				</Alert>
			)}
			{data?.enabled && data.origin === window.location.origin && (
				<Button
					className="mt-3"
					type="button"
					fullWidth
					variant="outline"
					color="azure"
					onClick={signIn}
					disabled={busy}
					isLoading={busy}
				>
					<T id="oidc.sign-in" data={{ provider: data.providerName || "OpenID Connect" }} />
				</Button>
			)}
		</>
	);
}
