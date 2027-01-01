import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { changeLocale } from "src/locale";
import { afterEach, expect, it, vi } from "vitest";
import Login from "./index";

const login = vi.fn();
vi.mock("src/context", () => ({ useAuthState: () => ({ login }) }));
vi.mock("src/hooks", () => ({ useHealth: () => ({}) }));
vi.mock("./OidcLogin", () => ({ default: () => null }));
vi.mock("src/components", async () => ({
	Button: (await import("src/components/Button")).Button,
	Page: "main",
	LocalePicker: () => null,
	ThemeSwitcher: () => null,
}));

afterEach(() => {
	cleanup();
	login.mockClear();
	changeLocale("en");
});

it.each(["Ada.Dev", "ada@example.com"])("submits %s as the login identity", async (identity) => {
	changeLocale("it");
	render(<Login />);
	const input = screen.getByRole("textbox", { name: "Email o nome utente" });
	fireEvent.change(input, { target: { value: identity } });
	fireEvent.change(screen.getByLabelText("Password"), { target: { value: "test-password" } });
	fireEvent.click(screen.getByRole("button"));
	await waitFor(() => expect(login).toHaveBeenCalledWith(identity, "test-password"));
});
