import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { StrictMode } from "react";
import { changeLocale } from "src/locale";
import { afterEach, expect, it, vi } from "vitest";
import OidcLogin from "./OidcLogin";

const { acceptLogin, post, get } = vi.hoisted(() => ({ acceptLogin: vi.fn(), post: vi.fn(), get: vi.fn() }));
vi.mock("src/api/backend/base", () => ({ get, post }));
vi.mock("src/context", () => ({ useAuthState: () => ({ acceptLogin }) }));
vi.mock("src/components", async () => ({ Button: (await import("src/components/Button")).Button }));

function show(providerName = "") {
	changeLocale("it");
	get.mockResolvedValue({ providerName, enabled: true, origin: location.origin });
	render(
		<StrictMode>
			<QueryClientProvider client={new QueryClient()}>
				<OidcLogin />
			</QueryClientProvider>
		</StrictMode>,
	);
}

afterEach(() => {
	cleanup();
	vi.resetAllMocks();
	sessionStorage.clear();
	changeLocale("en");
	history.replaceState(null, "", "/");
});

it("redeems the callback once and passes the challenge to the local sign-in flow", async () => {
	sessionStorage.setItem("npm.oidc", "transaction");
	history.replaceState(null, "", "/login?code=example&state=state");
	const challenge = { requires2fa: true, challengeToken: "test" };
	post.mockResolvedValue(challenge);
	show();
	await waitFor(() => expect(acceptLogin).toHaveBeenCalledWith(challenge));
	expect(post).toHaveBeenCalledTimes(1);
	expect(post).toHaveBeenCalledWith({
		url: "/oidc/finish",
		data: { handle: "transaction", query: "?code=example&state=state" },
		noAuth: true,
	});
	expect(location.search).toBe("");
	expect(sessionStorage.getItem("npm.oidc")).toBeNull();
});

it("rejects a callback opened without the initiating tab's handle", async () => {
	history.replaceState(null, "", "/login?code=example&state=state");
	show();
	expect(await screen.findByRole("alert")).toBeVisible();
	expect(await screen.findByRole("button")).toHaveTextContent("Accedi con OpenID Connect");
	expect(post).not.toHaveBeenCalled();
});

it("shows the configured provider name in the localized sign-in button", async () => {
	show("Authentik");
	expect(await screen.findByRole("button", { name: "Accedi con Authentik" })).toBeVisible();
});
