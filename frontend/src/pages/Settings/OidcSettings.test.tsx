import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import OidcSettings from "./OidcSettings";

const { get, put } = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn() }));
vi.mock("src/api/backend/base", () => ({ get, put }));
vi.mock("src/components", async () => ({ Button: (await import("src/components/Button")).Button }));
vi.mock("src/locale", () => ({ T: ({ id }: { id: string }) => id }));

afterEach(cleanup);

it("shows the redirect URI and preserves the secret only for an unchanged client", async () => {
	const saved = {
		providerName: "",
		enabled: true,
		clientId: "panel",
		origin: "https://panel.example.org",
		issuer: "https://id.example.org",
		hasSecret: true,
	};
	get.mockResolvedValue(saved);
	put.mockResolvedValue(saved);
	render(<OidcSettings />);
	expect(await screen.findByText("https://panel.example.org/login")).toBeVisible();
	const secret = screen.getByLabelText(/oidc.secret/);
	expect(secret).toHaveValue("");
	expect(secret).not.toBeRequired();
	fireEvent.change(screen.getByLabelText(/oidc.provider-name/), { target: { value: " Authentik " } });
	fireEvent.click(screen.getByRole("button", { name: "save" }));
	expect(await screen.findByText("oidc.saved")).toBeVisible();
	expect(put).toHaveBeenCalledWith({
		url: "/oidc/config",
		data: {
			enabled: true,
			clientId: saved.clientId,
			issuer: saved.issuer,
			origin: saved.origin,
			clientSecret: "",
			providerName: "Authentik",
		},
	});
	fireEvent.change(screen.getByLabelText("oidc.clientId"), { target: { value: "changed" } });
	expect(secret).toBeRequired();
});
